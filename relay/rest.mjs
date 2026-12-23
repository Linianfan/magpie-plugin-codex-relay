import { accessSync, constants, readFileSync, writeFileSync, renameSync, mkdirSync, readdirSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { homedir } from 'node:os';
import { createHash } from 'node:crypto';
import { DATA_DIR } from './config.mjs';

export const idOf = pin => createHash('sha256').update(String(pin)).digest('hex').slice(0, 12);
export const emailOf = value => {
  const text = String(value || '').trim();
  const match = text.match(/[^\s·<>()]+@[^\s·<>()]+/);
  return match ? match[0].replace(/[.,;:]+$/, '') : text;
};
export const normalize = value => String(value || '').trim().toLowerCase();
export const emailKeyOf = user => normalize(emailOf(user));
export const REST_MS = Math.max(1, Number(process.env.CODEX_RELAY_REST_HOURS) || 48) * 60 * 60 * 1000;
export const REVOKED_REST_MS = Math.max(1, Number(process.env.CODEX_RELAY_REVOKED_HOURS) || 5) * 60 * 60 * 1000;
export const REST_KINDS = new Set(['luna', 'revoked']);
export const isLoginRevokedSignal = value => /sign-in was revoked|vendor revoked this sign-in|token_revoked|refresh_token_reused|invalidated oauth|sign-in has expired|sign in again|服务商撤回/i.test(String(value || ''));
export function topModelOf(item) {
  const used = Number(item?.usedOutputs ?? item?.used_outputs ?? 0);
  const prediction = String(item?.prediction || '').trim().toLowerCase();
  if (!prediction) return null;
  if (used <= 0 && (item?.usedOutputs !== undefined || item?.used_outputs !== undefined)) return null;
  return prediction;
}
export function hasFullSamples(item) {
  const used = Number(item?.usedOutputs ?? item?.used_outputs ?? 0);
  const state = item?.state;
  return used >= 3 && (state === 'completed' || state === undefined);
}
export function needsContinuation(item) {
  return !hasFullSamples(item);
}
export function decideRoundTopModel(runs) {
  const counts = {};
  let validRuns = 0;
  for (const run of runs || []) {
    const top = topModelOf(run);
    if (!top) continue;
    counts[top] = (counts[top] || 0) + 1;
    validRuns++;
  }
  if (!validRuns) {
    return { decided: false, winner: null, counts, validRuns: 0, isLuna: false };
  }
  let maxVotes = 0;
  let winners = [];
  for (const [model, votes] of Object.entries(counts)) {
    if (votes > maxVotes) {
      maxVotes = votes;
      winners = [model];
    } else if (votes === maxVotes) {
      winners.push(model);
    }
  }
  if (winners.length > 1 && !winners.includes('gpt-5.6-luna')) {
    return { decided: false, winner: null, counts, validRuns, isLuna: false };
  }
  const winner = winners.includes('gpt-5.6-luna') ? 'gpt-5.6-luna' : winners[0];
  return { decided: true, winner, counts, validRuns, isLuna: winner === 'gpt-5.6-luna' };
}
export function hasSufficientLunaEvidence(item = {}) {
  return topModelOf(item) === 'gpt-5.6-luna' && hasFullSamples(item);
}
export function isStrongPartialLuna({ prediction, usedOutputs, rankingScore, astraScore } = {}) {
  const used = Number(usedOutputs) || 0;
  if (prediction !== 'gpt-5.6-luna' || used < 2) return false;
  if (!Number.isFinite(rankingScore) || rankingScore < 3.5) return false;
  if (Number.isFinite(astraScore) && rankingScore - astraScore < 2.0) return false;
  return true;
}
const statePath = () => process.env.MAGPIE_RELAY_REST_FILE || join(DATA_DIR, 'rest.json');
const jobsPath = () => join(homedir(), '.config', 'magpie', 'fingerprint', 'jobs');
const clearedRetentionMs = 30 * 24 * 3600_000;

// Keep only the fields used by enforcement. Job samples can be much larger.
function summarizeJob(job, name) {
  const createdAt = typeof job?.createdAt === 'string' ? job.createdAt : '';
  const diagnoses = new Map();
  for (const result of Array.isArray(job?.results) ? job.results : []) {
    if (result?.state !== 'completed') continue;
    const target = result.target || {};
    if (!['codex/gpt-6.3-astra', 'gpt-6.3-astra'].includes(target.model)) continue;
    const user = normalize(target.account) || normalize(target.accountName);
    if (!user) continue;
    const analysis = result.analysis || {};
    const usedOutputs = Number(analysis.used_outputs) || 0;
    const prediction = topModelOf(analysis);
    if (!prediction || !hasFullSamples({ state: result.state, usedOutputs })) continue;
    const samples = Array.isArray(result.samples) ? result.samples : [];
    diagnoses.set(user, {
      createdAt, prediction, usedOutputs,
      truncatedSamples: samples.filter(sample => sample?.state === 'truncated').length,
      probability: analysis.probability ?? null,
      job: job.id || name.slice(0, -5)
    });
  }
  return { time: Date.parse(createdAt), diagnoses };
}

export function restIdentities(accounts) {
  const byId = new Map(), emailCounts = new Map();
  for (const account of accounts || []) {
    if (account?.provider !== 'codex' || account?.kind !== 'account' || !account.pin || !account.user) continue;
    byId.set(idOf(account.pin), account);
  }
  for (const account of byId.values()) {
    const email = emailKeyOf(account.user);
    emailCounts.set(email, (emailCounts.get(email) || 0) + 1);
  }
  function match(records, id, user) {
    if (records.has(id)) return records.get(id);
    // Exact PINs elsewhere in this snapshot cannot be migration sources.
    const absent = [...records.values()].filter(item => !byId.has(item.id));
    const named = absent.find(item => normalize(item.user) === user);
    if (named) return named;
    const emailKey = emailKeyOf(user);
    if (!emailKey || emailCounts.get(emailKey) !== 1) return;
    const matches = absent.filter(item => item.emailKey === emailKey);
    if (matches.length === 1) return matches[0];
  }
  return { byId, emailCounts, match };
}

export class RestRegistry {
  constructor({ now = Date.now, file = statePath(), jobs = jobsPath(), restMs = REST_MS } = {}) {
    this.now = now;
    this.file = file;
    this.jobs = jobs;
    this.jobIndex = new Map();
    this.restMs = restMs;
    this.records = new Map();
    this.cleared = new Map();
    this.emailCounts = new Map();
    this.lastPersistError = '';
    this.load();
  }

  load() {
    const records = new Map();
    const cleared = new Map();
    try {
      const data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(this.file)));
      const rows = Array.isArray(data) ? data : data?.records;
      if (!Array.isArray(rows) || (data.version !== undefined && data.version !== 1) ||
          (data.cleared !== undefined && (!data.cleared || typeof data.cleared !== 'object' || Array.isArray(data.cleared)))) {
        throw new SyntaxError('invalid_rest_state');
      }
      for (const row of rows) {
        if (typeof row?.id !== 'string' || !row.id || records.has(row.id) ||
            typeof row.user !== 'string' || !normalize(row.user) || !Number.isFinite(Date.parse(row.restSince))) {
          throw new SyntaxError('invalid_rest_record');
        }
        records.set(row.id, {...row, kind: REST_KINDS.has(row.kind) ? row.kind : 'luna', emailKey: emailKeyOf(row.user)});
      }
      for (const [key, value] of Object.entries(data.cleared || {})) {
        const userKey = normalize(key);
        if (!userKey || !value || typeof value !== 'object' || Array.isArray(value)) throw new SyntaxError('invalid_cleared');
        cleared.set(userKey, {
          at: value.at || null,
          job: value.job || null,
          ...(value.pendingRelogin === true ? { pendingRelogin: true } : {})
        });
      }
      this.loadState = 'valid';
    } catch (error) {
      if (error?.code !== 'ENOENT') {
        this.loadState = error instanceof SyntaxError || error.code === 'ERR_ENCODING_INVALID_ENCODED_DATA'
          ? 'corrupt' : 'unreadable';
        this.lastLoadError = String(error?.code || 'rest_' + this.loadState);
        return;
      }
      this.loadState = 'missing';
    }
    this.records = records;
    this.cleared = cleared;
    this.lastLoadError = '';
    this.lastPersistError = '';
  }

  snapshot() {
    return { records: new Map(this.records), cleared: new Map(this.cleared), emailCounts: new Map(this.emailCounts) };
  }

  commit(previous) {
    if (this.persist()) return;
    Object.assign(this, previous);
    this.lastPersistError ||= 'rest_persist_failed';
    throw Object.assign(new Error('rest_persist_failed'), { status: 503, code: 'rest_persist_failed' });
  }

  persist() {
    if (this.lastLoadError) {
      this.lastPersistError = this.lastLoadError;
      return false;
    }
    try {
      mkdirSync(dirname(this.file), {recursive: true});
      const temp = `${this.file}.${process.pid}.tmp`;
      writeFileSync(temp, JSON.stringify({
        version: 1,
        records: [...this.records.values()],
        cleared: Object.fromEntries(this.cleared)
      }));
      renameSync(temp, this.file);
      this.lastPersistError = '';
      return true;
    } catch (error) {
      this.lastPersistError = String(error?.code || 'rest_persist_failed');
      console.error('Could not save rest state', this.lastPersistError);
      return false;
    }
  }

  clearedKeys(user) {
    const key = normalize(user);
    const email = emailKeyOf(user);
    const keys = new Set([key]);
    if (email && !(this.emailCounts.get(email) > 1)) {
      keys.add(email);
      for (const other of this.cleared.keys()) {
        if (emailKeyOf(other) === email) keys.add(other);
      }
    }
    return keys;
  }

  isClearedDiagnosis(user, diagnosis) {
    for (const key of this.clearedKeys(user)) {
      const cleared = this.cleared.get(key);
      if (!cleared) continue;
      if (cleared.job && cleared.job === diagnosis?.job) return true;
      if (Date.parse(diagnosis?.createdAt) <= Date.parse(cleared.at)) return true;
    }
    return false;
  }

  isPendingRelogin(user) {
    for (const key of this.clearedKeys(user)) {
      if (this.cleared.get(key)?.pendingRelogin === true) return true;
    }
    return false;
  }

  clearPendingRelogin(user) {
    let changed = false;
    for (const key of this.clearedKeys(user)) {
      const entry = this.cleared.get(key);
      if (entry?.pendingRelogin === true) {
        this.cleared.set(key, { at: entry.at || null, job: entry.job || null });
        changed = true;
      }
    }
    return changed;
  }

  scanLatest() {
    return this.scanJobs().latest;
  }

  scanJobs() {
    const latest = new Map();
    const next = new Map();
    // Only an empty, successfully listed directory has no lower bound on job age.
    let earliestCreatedAt = Infinity;
    let files = [];
    try {
      files = readdirSync(this.jobs);
    } catch {
      this.jobIndex.clear();
      return { latest, earliestCreatedAt: NaN };
    }
    for (const name of files) {
      if (!name.endsWith('.json')) continue;
      const file = join(this.jobs, name);
      let entry = this.jobIndex.get(name);
      try {
        const stat = statSync(file);
        if (!stat.isFile()) {
          earliestCreatedAt = NaN;
          continue;
        }
        const { mtimeMs, size } = stat;
        if (entry && entry.mtimeMs === mtimeMs && entry.size === size) {
          accessSync(file, constants.R_OK);
        } else {
          const job = JSON.parse(readFileSync(file, 'utf8'));
          entry = { mtimeMs, size, ...summarizeJob(job, name) };
        }
      } catch {
        earliestCreatedAt = NaN;
        continue;
      }
      next.set(name, entry);
      // Include every job, even queued/failed ones. An unknown age blocks pruning.
      earliestCreatedAt = Math.min(earliestCreatedAt, entry.time);
      for (const [user, diagnosis] of entry.diagnoses) {
        const previous = latest.get(user);
        if (!previous || diagnosis.createdAt >= previous.createdAt) latest.set(user, diagnosis);
      }
    }
    this.jobIndex = next;
    return { latest, earliestCreatedAt };
  }

  pruneCleared(now, earliestCreatedAt) {
    const cutoff = Math.min(now - clearedRetentionMs, earliestCreatedAt);
    let changed = false;
    for (const [key, entry] of this.cleared) {
      if (entry?.pendingRelogin === true) continue;
      if (typeof entry?.at === 'string' && Date.parse(entry.at) < cutoff) {
        this.cleared.delete(key);
        changed = true;
      }
    }
    return changed;
  }

  enforce(accounts, now = this.now(), {scan = true, identities = restIdentities(accounts), revokedUsers = new Map(), recoveredUsers = new Set()} = {}) {
    if (this.lastLoadError) return { changed: false, forcedOff: [], byId: new Map(), expiredReleased: [], prunedMissing: [] };
    const previous = this.snapshot();
    // Unlike mark/remove, enforcement can migrate and edit existing rows in place.
    for (const [id, row] of previous.records) previous.records.set(id, { ...row });
    const { latest, earliestCreatedAt } = scan ? this.scanJobs() : {};
    let changed = scan && this.pruneCleared(now, earliestCreatedAt);
    const forcedOff = [];
    const expiredReleased = [];
    const prunedMissing = [];
    const { byId, emailCounts, match } = identities;
    this.emailCounts = emailCounts;
    for (const [id, account] of byId) {
      const user = normalize(account.user);
      const emailKey = emailKeyOf(user);
      let record = match(this.records, id, user);
      if (record && record.id !== id) {
        this.records.delete(record.id);
        record.id = id;
        this.records.set(id, record);
        changed = true;
      }
      if (!record && latest) {
        const diagnosis = latest.get(user);
        if (diagnosis?.prediction === 'gpt-5.6-luna' && !this.isClearedDiagnosis(user, diagnosis)) {
          record = {
            id,
            user: account.user,
            emailKey,
            restSince: new Date(now).toISOString(),
            markedAt: new Date(now).toISOString(),
            prediction: diagnosis.prediction,
            usedOutputs: diagnosis.usedOutputs,
            probability: diagnosis.probability,
            job: diagnosis.job
          };
          this.records.set(id, record);
          changed = true;
        }
      }
      const revokedReason = revokedUsers instanceof Map ? revokedUsers.get(user) : revokedUsers.has?.(user) ? 'login_revoked' : null;
      if (revokedReason && !record) {
        if (!this.isPendingRelogin(user)) {
          record = {
            id,
            user: account.user,
            emailKey,
            kind: 'revoked',
            restSince: new Date(now).toISOString(),
            markedAt: new Date(now).toISOString(),
            prediction: 'login-revoked',
            usedOutputs: null,
            probability: null,
            job: null,
            reason: typeof revokedReason === 'string' ? revokedReason : 'login_revoked'
          };
          this.records.set(id, record);
          changed = true;
        }
      } else if (scan && !revokedReason && account.lapsed !== true && recoveredUsers.has(user) && this.isPendingRelogin(user)) {
        if (this.clearPendingRelogin(user)) changed = true;
      }
      if (!record) continue;
      if (!REST_KINDS.has(record.kind)) {
        record.kind = 'luna';
        changed = true;
      }
      if (record.user !== account.user || record.emailKey !== emailKey) {
        record.user = account.user;
        record.emailKey = emailKey;
        changed = true;
      }
      // Keep the departure marker until the relay commits a successful unlock.
      if (record.missingSince && account.on === true && now - Date.parse(record.restSince) >= this.durationFor(record)) {
        expiredReleased.push({id, account, record});
        continue;
      }
      if (record.missingSince) {
        delete record.missingSince;
        changed = true;
      }
      if (account.on === true) forcedOff.push({id, account, record});
    }
    if (Array.isArray(accounts)) {
      for (const record of [...this.records.values()]) {
        if (byId.has(record.id)) continue;
        if (!record.missingSince) {
          record.missingSince = new Date(now).toISOString();
          changed = true;
        } else if (now - Date.parse(record.missingSince) >= this.durationFor(record)) {
          this.records.delete(record.id);
          this.cleared.set(normalize(record.user), { at: new Date(now).toISOString(), job: record.job || null });
          prunedMissing.push(record);
          changed = true;
        }
      }
    }
    if (changed) this.commit(previous);
    return {changed, forcedOff, byId, expiredReleased, prunedMissing};
  }

  get(id) {
    if (this.records.has(id)) return this.records.get(id);
    const matches = [...this.records.values()].filter(record => record.id.startsWith(id));
    return matches.length === 1 ? matches[0] : null;
  }

  hasUser(user) {
    const target = normalize(user);
    if (!target) return false;
    const email = emailKeyOf(target);
    let matches = 0;
    for (const record of this.records.values()) {
      if (normalize(record.user) === target) return true;
      if (email && record.emailKey === email) matches++;
    }
    return matches === 1 && !(this.emailCounts.get(email) > 1);
  }

  remaining(id, now = this.now()) {
    const record = this.get(id);
    if (!record) return null;
    return Math.max(0, this.durationFor(record) - (now - Date.parse(record.restSince)));
  }

  durationFor(record) {
    return record?.kind === 'revoked' ? REVOKED_REST_MS : this.restMs;
  }

  remove(id, { now = this.now(), recordCleared = true, persist = true } = {}) {
    const record = this.get(id);
    if (!record) return false;
    const previous = this.snapshot();
    this.records.delete(record.id);
    if (recordCleared) {
      this.cleared.set(normalize(record.user), {
        at: new Date(now).toISOString(),
        job: record.job || null,
        ...(record.kind === 'revoked' ? { pendingRelogin: true } : {})
      });
    }
    if (persist) this.commit(previous);
    return true;
  }

  mark(id, user, diagnosis, now = this.now(), kind = 'luna') {
    const previous = this.snapshot();
    for (const key of this.clearedKeys(user)) this.cleared.delete(key);
    const existing = this.get(id) || [...this.records.values()].find(row => normalize(row.user) === normalize(user));
    // A 48-hour Luna isolation is never shortened by a later revoked-login signal.
    const effectiveKind = existing?.kind === 'luna' ? 'luna' : (REST_KINDS.has(kind) ? kind : 'luna');
    const restSince = existing?.kind === effectiveKind && existing?.restSince ? existing.restSince : new Date(now).toISOString();
    const record = {
      id,
      user,
      emailKey: emailKeyOf(user),
      kind: effectiveKind,
      restSince,
      markedAt: new Date(now).toISOString(),
      prediction: diagnosis?.prediction || 'gpt-5.6-luna',
      usedOutputs: diagnosis?.usedOutputs ?? null,
      probability: diagnosis?.probability ?? null,
      job: diagnosis?.job || null,
      reason: diagnosis?.reason || (effectiveKind === 'revoked' ? 'login_revoked' : null)
    };
    this.records.set(id, record);
    this.commit(previous);
    return record;
  }

  report(entries, now = this.now(), { isolatedUsers } = {}) {
    const isolatedSet = new Set(
      [...(isolatedUsers || [])].map(u => normalize(u)).filter(Boolean)
    );
    const list = [];
    for (const record of this.records.values()) {
      const entry = entries instanceof Map ? entries.get(record.id) : null;
      const on = entry ? (typeof entry.on === 'boolean' ? entry.on : entry.enabled === true) : null;
      const remainingMs = Math.max(0, this.durationFor(record) - (now - Date.parse(record.restSince)));
      list.push({
        id: record.id,
        short: record.id.slice(0, 6),
        email: emailOf(record.user),
        present: Boolean(entry),
        on,
        proxyIsolated: isolatedSet.has(normalize(record.user)),
        restSince: record.restSince,
        markedAt: record.markedAt || record.restSince,
        kind: record.kind === 'revoked' ? 'revoked' : 'luna',
        poolKind: record.kind === 'revoked' ? 'revoked' : 'luna',
        durationMs: this.durationFor(record),
        missingSince: record.missingSince || null,
        prediction: record.prediction || 'gpt-5.6-luna',
        usedOutputs: record.usedOutputs ?? null,
        probability: record.probability ?? null,
        job: record.job || null,
        reason: record.reason || null,
        remainingMs,
        canRelease: remainingMs === 0
      });
    }
    return list.sort((a, b) => Date.parse(a.restSince) - Date.parse(b.restSince));
  }
}
