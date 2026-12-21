import { StringDecoder } from 'node:string_decoder';
import { promisify } from 'node:util';
import { gunzip, zstdDecompress, brotliDecompress, inflate } from 'node:zlib';
import { readSignals, effortName } from './evidence.mjs';
import { digest, problem } from './pool.mjs';

const decoders = new Map(Object.entries({gzip:gunzip, zstd:zstdDecompress, br:brotliDecompress, deflate:inflate}));
const maxBytes = 64 * 1024 * 1024;
const astra = new Set(['codex/gpt-6.3-astra', 'gpt-6.3-astra']);

export async function getBody(req) {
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
    const data = JSON.parse(raw.toString('utf8'));
    return {data,raw};
  } catch (err) {
    if (err.code === 'ERR_BUFFER_TOO_LARGE') throw problem(413,'body_too_large');
    throw problem(400,'invalid_body');
  }
}

export function isAudioUnsupportedError(code = '', message = '') {
  const c = String(code || '');
  const m = String(message || '');
  if (/(?:corrupt|decode|decoding|base64|too long|duration|file size|too large|sample rate|format must be|supported formats|invalid audio data|failed to parse audio)/i.test(m)) {
    return false;
  }
  return /(?:audio_not_supported|unsupported_audio|model_cannot_accept_audio)/i.test(c) ||
    /(?:does not support|doesn't support|cannot accept|can't accept|not supported|unsupported|cannot process|not allowed).*(?:input_audio|audio)/i.test(m) ||
    /(?:input_audio|audio).*(?:not supported|unsupported|cannot be used|only accepts text|not allowed for this model|not available for this model)/i.test(m) ||
    /invalid value:\s*['"]?input_audio['"]?/i.test(m);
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

function waitMs(headers = {}) {
  const after = headers['retry-after'];
  const seconds = Number(after);
  const until = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(after) - Date.now();
  return Math.max(0,Number.isFinite(until) ? until : 0,Number(headers['retry-after-ms']) || 0);
}

export class Monitor {
  constructor(status, headers, stream) {
    this.result = {status, retryMs:waitMs(headers)};
    this.result.quality = {};
    readSignals(this.result.quality, headers);
    this.stream = stream;
    this.decoder = new StringDecoder('utf8');
    this.pending = '';
    this.complete = false;
  }
  observe(event) {
    if (!event) return;
    const payload = event.response || event;
    if (!event.type || event.type === 'response' || event.object?.startsWith?.('chat.completion') ||
        event.response || ['response.created','response.completed','response.done','response.in_progress','response.failed','response.incomplete','codex.response.metadata'].includes(event.type)) {
      readSignals(this.result.quality,event.headers,payload);
      if (event.response && event.safety_buffering) readSignals(this.result.quality,null,{safety_buffering:event.safety_buffering});
      if (payload.headers && event.response) readSignals(this.result.quality,payload.headers);
    }
    if (event.type === 'response.incomplete' || payload.status === 'incomplete' ||
        ['length','content_filter'].includes(payload.choices?.[0]?.finish_reason)) this.result.incomplete=true;
    if (event.type === 'response.failed' || event.type === 'error' || payload.error) this.result.failed=true;
    const usage = payload.usage;
    const cached = usage?.input_tokens_details?.cached_tokens ?? usage?.prompt_tokens_details?.cached_tokens;
    if (Number.isFinite(cached) && cached >= 0) this.result.cached = cached;
    if (typeof payload.id === 'string' && payload.id.startsWith('resp_')) this.result.response = payload.id;
    if (['response.completed','response.done','response.incomplete','response.failed','error'].includes(event.type)) this.complete = true;
    if (event.type !== 'error' && event.type !== 'response.failed' && !payload.error && this.result.status < 400) return;
    const error = payload.error || event;
    const code = String(error.code || error.type || '');
    const message = String(error.message || '');
    const status = Number(event.status_code || error.status_code || error.status);
    if (status >= 400 && status <= 599) this.result.status = status;
    if (code === 'server_is_overloaded' || /servers are currently overloaded/i.test(message)) this.result.status = 529;
    else if (/usage_limit_reached|insufficient_quota|rate_limit/.test(code)) this.result.status = 429;
    else if (code === 'invalid_request_error') this.result.status = 400;
    else if (code === 'service_unavailable_error' && this.result.status < 400) this.result.status = 503;
    else if (this.result.status < 400) this.result.status = 502;
    this.result.accountQuota = /usage_limit_reached|insufficient_quota/.test(code) || /out of its allowance/.test(message);
    if (isAudioUnsupportedError(code, message)) this.result.audioUnsupported = true;
    this.result.retryMs = Math.max(this.result.retryMs, waitMs(error.headers), waitMs(event.headers),
      Number(error.resets_in_seconds || error.retry_after || 0) * 1000 || 0);
  }
  parse(text) {
    if (text === '[DONE]') { this.complete = true; return; }
    if (!text.startsWith('{')) return;
    try { this.observe(JSON.parse(text)); } catch (err) { if (!(err instanceof SyntaxError)) throw err; }
  }
  write(chunk) {
    if (this.skipping && !this.stream) return;
    this.pending += this.decoder.write(chunk);
    if (this.stream) {
      let pos;
      while ((pos = this.pending.indexOf('\n')) >= 0) {
        const line = this.pending.slice(0,pos);
        this.pending = this.pending.slice(pos+1);
        if (!this.skipping && line.startsWith('data:')) this.parse(line.slice(5).trim());
        this.skipping = false;
      }
    }
    if (this.pending.length > 2 * 1024 * 1024) { this.pending = ''; this.skipping = true; }
  }
  finish() {
    const tail = (this.pending + this.decoder.end()).trim();
    if (!this.skipping) this.parse(tail.replace(/^data:\s*/,''));
    if (this.stream && !this.complete && this.result.status < 400) {
      this.result.status = 502;
      this.result.incomplete = true;
    }
    return this.result;
  }
}
