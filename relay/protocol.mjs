import { promisify } from 'node:util';
import { gunzip, zstdDecompress, brotliDecompress, inflate } from 'node:zlib';
import { readSignals, effortName } from './evidence.mjs';
import { digest, problem, MAX_RETRY_MS } from './pool.mjs';
import { isLoginRevokedSignal } from './rest.mjs';

const decoders = new Map(Object.entries({gzip:gunzip, zstd:zstdDecompress, br:brotliDecompress, deflate:inflate}));
const modelBodyLimit = 64 * 1024 * 1024;
const maxObservationBytes = 2 * 1024 * 1024;
const astra = new Set(['codex/gpt-6.3-astra', 'gpt-6.3-astra']);
function hasAudioToken(value) {
  const source = String(value || '');
  const token = /input_audio|audio/ig;
  for (const match of source.matchAll(token)) {
    const start = match.index;
    const end = start + match[0].length;
    const before = source[start - 1] || '';
    const after = source[end] || '';
    if (/[_$\w]/.test(before) || /[_$\w]/.test(after)) continue;
    let tokenEnd = end;
    if (before === "'" || before === '"') {
      if (after !== before) continue;
      tokenEnd++;
    } else if (after === "'" || after === '"') {
      continue;
    }
    if (/^\.[A-Za-z_$][\w$]*/.test(source.slice(tokenEnd))) continue;
    return true;
  }
  return false;
}

export async function getBody(req, { maxBytes = modelBodyLimit } = {}) {
  const parts = [];
  let size = 0;
  if (Number(req.headers['content-length']) > maxBytes) throw problem(413,'body_too_large');
  for await (const part of req.iterator({destroyOnReturn:false})) {
    size += part.length;
    if (size > maxBytes) throw problem(413,'body_too_large');
    parts.push(part);
  }
  const encoding = req.headers['content-encoding']?.toLowerCase() || 'identity';
  const decode = decoders.get(encoding);
  if (!decode && encoding !== 'identity') throw problem(415,'unsupported_encoding');
  try {
    const bytes = Buffer.concat(parts);
    const raw = decode ? await promisify(decode)(bytes,{maxOutputLength:maxBytes}) : bytes;
    const data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
    return {data,raw};
  } catch (err) {
    if (err.code === 'ERR_BUFFER_TOO_LARGE') throw problem(413,'body_too_large');
    throw problem(400,'invalid_body');
  }
}

export function isAudioUnsupportedError(code = '', message = '') {
  const c = String(code || '');
  const m = String(message || '');
  if (/audio_(?:format|codec|encoding|file)|(?:format|codec|encoding|mime type|bitrate|channels?)\b/i.test(c + ' ' + m)) return false;
  if (/(?:corrupt|decode|decoding|base64|too long|duration|file size|too large|sample rate|format must be|supported formats|invalid audio data|failed to parse audio)/i.test(m)) {
    return false;
  }
  return /^(?:audio_not_supported|unsupported_audio|model_cannot_accept_audio)$/i.test(c) ||
    /(?:model|gpt-[\w.-]+).*(?:does not support|doesn't support|cannot accept|can't accept|cannot process|only accepts text).*$/i.test(m) && hasAudioToken(m) ||
    /(?:not supported|unsupported|cannot be used|not allowed|not available).*model/i.test(m) && hasAudioToken(m) ||
    /invalid value:\s*(?:(['"])input_audio\1|input_audio)(?![_$\w]|\.[A-Za-z_$][\w$]*)/i.test(m);
}

export function prepare(body, headers) {
  const {data,raw} = body;
  const model = data?.model;
  if (typeof model !== 'string' || !model.trim()) throw problem(400,'missing_model');
  if (model.startsWith('codex-relay/')) throw problem(400,'relay_loop_use_codex_model');
  let hasAudio = false;
  if (astra.has(model)) {
    for (const items of [data.input, data.messages]) {
      if (!Array.isArray(items)) continue;
      for (const item of items) {
        for (const parts of [item?.content,item?.output]) {
          if (!Array.isArray(parts)) continue;
          if (parts.some(part => part?.type === 'input_audio')) hasAudio = true;
        }
      }
    }
    if (model === 'gpt-6.3-astra') data.model = 'codex/gpt-6.3-astra';
  }
  const sid = headers['x-magpie-session'] || headers.session_id || headers['x-session-id'] ||
    headers['x-deepseek-harness-session-id'] || headers['x-client-session-id'] || data.prompt_cache_key;
  const scope = digest((headers.authorization || headers['x-api-key'] || '')+'|'+data.model);
  const session = typeof sid === 'string' && sid ? digest(scope+'|session|'+sid) : undefined;
  const responseKey = id => id ? digest(scope+'|response|'+id) : undefined;
  return {
    raw: model !== data.model ? Buffer.from(JSON.stringify(data)) : raw,
    job:{model:data.model,session,previous:responseKey(data.previous_response_id),
      effort:effortName(data.reasoning?.effort ?? data.reasoning_effort),
      toolCount:Array.isArray(data.tools) ? data.tools.length : 0,
      hasAudio},
    responseKey, filtered:0, stream:data.stream === true
  };
}

function retryDelay(value, unit = 1) {
  if (typeof value !== 'number' && typeof value !== 'string') return 0;
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.min(n, MAX_RETRY_MS / unit) * unit : 0;
}

function waitMs(headers) {
  let wait = 0;
  for (const [key, value] of Object.entries(headers ?? {})) {
    const name = key.toLowerCase();
    if (name === 'retry-after-ms') wait = Math.max(wait, retryDelay(value));
    if (name === 'retry-after') {
      const delay = typeof value === 'string' && Number.isNaN(Number(value))
        ? retryDelay(Date.parse(value) - Date.now()) : retryDelay(value, 1000);
      wait = Math.max(wait, delay);
    }
  }
  return wait;
}

export const isEventStream = type => type?.split(';', 1)[0].trim().toLowerCase() === 'text/event-stream';

export class Monitor {
  constructor(status, headers, stream) {
    this.result = {httpStatus: status, status, retryMs:waitMs(headers)};
    this.eventBytes = 0;
    this.eventData = '';
    this.eventType = '';
    this.result.quality = {};
    readSignals(this.result.quality, headers);
    this.stream = stream;
    this.decoder = new TextDecoder('utf-8', { fatal: true });
    this.openChoices = new Set();
    this.pending = '';
    this.complete = false;
  }
  observe(event) {
    if (!event) return;
    const payload = event.response || event;
    const layers = [...new Set([event, payload, event.error, event.response?.error, payload.error])].filter(layer => layer && typeof layer === 'object');
    if (!event.type || event.type === 'response' || event.object?.startsWith?.('chat.completion') ||
        event.response || ['response.created','response.completed','response.done','response.in_progress','response.failed','response.incomplete','codex.response.metadata'].includes(event.type)) {
      readSignals(this.result.quality,event.headers,payload);
      if (event.response && event.safety_buffering) readSignals(this.result.quality,null,{safety_buffering:event.safety_buffering});
      if (payload.headers && event.response) readSignals(this.result.quality,payload.headers);
    }
    if (['response.incomplete', 'response.cancelled', 'response.canceled'].includes(event.type) ||
        (!this.stream && ['response.created', 'response.queued', 'response.in_progress'].includes(event.type)) ||
        layers.some(layer => ['incomplete', 'cancelled', 'canceled'].includes(layer.status) ||
          (!this.stream && (layer.status === 'queued' || layer.status === 'in_progress')))) {
      this.result.incomplete = true;
    }
    const failed = event.type === 'response.failed' || event.type === 'error' ||
      layers.some(layer => layer.status === 'failed' || layer.error);
    if (failed) this.result.failed=true;
    const usage = payload.usage;
    const cached = usage?.input_tokens_details?.cached_tokens ?? usage?.prompt_tokens_details?.cached_tokens;
    if (Number.isFinite(cached) && cached >= 0) this.result.cached = cached;
    if (typeof payload.id === 'string' && payload.id.startsWith('resp_')) this.result.response = payload.id;
    if (['response.completed','response.done','response.incomplete','response.failed','error'].includes(event.type)) this.complete = true;
    if (Array.isArray(payload.choices)) {
      for (const [position, choice] of payload.choices.entries()) {
        const index = choice?.index ?? position;
        const reason = choice?.finish_reason;
        if (reason === 'error' || (choice?.error !== undefined && choice.error !== null && choice.error !== '')) this.result.failed = true;
        if (!reason) this.openChoices.add(index);
        else {
          this.openChoices.delete(index);
          if (['length','content_filter','cancelled','canceled'].includes(reason)) this.result.incomplete = true;
        }
      }
      // A final usage-only chunk may have no choices at all.
      if (payload.choices.length) this.complete = this.openChoices.size === 0;
      else if (!this.stream) this.result.incomplete = true;
    }
    const statuses = layers.flatMap(layer => [layer.status_code, layer.status, layer.error?.status_code, layer.error?.status]).map(Number);
    const status = statuses.find(n => n >= 400 && n <= 599);
    const signals = layers.map(layer => ({
      code: String(layer.code || layer.type || ''),
      message: String(layer.message || '')
    }));
    for (const layer of layers) {
      this.result.retryMs = Math.max(this.result.retryMs, waitMs(layer.headers),
        retryDelay(layer.resets_in_seconds, 1000), retryDelay(layer.retry_after, 1000), retryDelay(layer.retry_after_ms));
    }
    if (!failed && !status && this.result.httpStatus < 400) return;
    this.explicitThrottle ??= [this.result.httpStatus, ...statuses].find(n => n === 429 || n === 529);
    if (status) this.result.status = status;
    if (this.explicitThrottle) this.result.status = this.explicitThrottle;
    else if (signals.some(({code, message}) => code === 'server_is_overloaded' || /servers are currently overloaded/i.test(message))) this.result.status = 529;
    else if (signals.some(({code}) => /usage_limit_reached|insufficient_quota|rate_limit/.test(code))) this.result.status = 429;
    else if (signals.some(({code}) => code === 'invalid_request_error')) this.result.status = 400;
    else if (signals.some(({code}) => code === 'service_unavailable_error') && this.result.status < 400) this.result.status = 503;
    else if (this.result.status < 400) this.result.status = 502;
    this.result.accountQuota ||= signals.some(({code, message}) => /usage_limit_reached|insufficient_quota/.test(code) || /out of its allowance/i.test(message));
    if (signals.some(({code, message}) => isAudioUnsupportedError(code, message))) this.result.audioUnsupported = true;
    if (signals.some(({code, message}) => isLoginRevokedSignal(code) || isLoginRevokedSignal(message))) this.result.revokedLogin = true;
  }
  parse(text) {
    if (this.stream && text === '[DONE]') return;
    let event;
    try { event = JSON.parse(text); } catch {}
    if (!event || typeof event !== 'object' || Array.isArray(event)) {
      this.result.observationError = true;
      return;
    }
    if (this.eventType && !event.type) event.type = this.eventType;
    this.observe(event);
  }
  endLine() {
    const line = this.pending;
    this.pending = '';
    if (!this.hasLine) {
      if (!this.skipping && this.eventData) this.parse(this.eventData.trim());
      this.eventBytes = 0;
      this.eventData = '';
      this.eventType = '';
      this.skipping = false;
    } else if (!this.skipping) {
      if (line.startsWith('data:')) this.eventData += line.slice(5).replace(/^ /, '') + '\n';
      if (line.startsWith('event:')) this.eventType = line.slice(6).trim();
    }
    this.hasLine = false;
  }
  append(text) {
    if (!text) return;
    this.hasLine = true;
    if (this.skipping) return;
    this.eventBytes += Buffer.byteLength(text);
    if (this.eventBytes > maxObservationBytes) {
      this.result.observationError = true;
      this.skipping = true;
      this.pending = '';
      this.eventData = '';
      return;
    }
    this.pending += text;
  }
  decode(chunk) {
    if (!this.decoder) return '';
    try { return this.decoder.decode(chunk, { stream: chunk !== undefined }); }
    catch (error) {
      if (error.code !== 'ERR_ENCODING_INVALID_ENCODED_DATA') throw error;
      // Observation is optional. Keep relaying the original chunks without learning from them.
      this.decoder = null;
      this.result.observationError = true;
      return '';
    }
  }
  write(chunk) {
    const text = this.decode(chunk);
    if (!this.stream) return this.append(text);
    let start = 0;
    for (const match of text.matchAll(/[\r\n]/g)) {
      this.append(text.slice(start, match.index));
      if (!(this.afterCR && match.index === start && match[0] === '\n')) this.endLine();
      this.afterCR = match[0] === '\r';
      start = match.index + 1;
    }
    if (start < text.length) {
      this.afterCR = false;
      this.append(text.slice(start));
    }
  }
  finish() {
    this.append(this.decode());
    if (!this.decoder) return this.result;
    if (this.stream) {
      if (this.hasLine) this.endLine();
      this.endLine();
    } else if (!this.skipping) {
      this.parse(this.pending.trim());
    }
    if (this.openChoices.size) this.result.incomplete = true;
    if (this.result.observationError || (this.stream && !this.complete)) {
      if (this.result.status < 400) this.result.status = 502;
      this.result.incomplete = true;
    }
    return this.result;
  }
}
