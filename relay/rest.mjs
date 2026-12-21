import { readFileSync, writeFileSync, renameSync, mkdirSync, readdirSync } from 'node:fs';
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

export class RestRegistry {
  constructor({ now = Date.now, file = statePath(), jobs = jobsPath(), restMs = REST_MS } = {}) {
    this.now = now;
    this.file = file;
    this.jobs = jobs;
    this.restMs = restMs;
    this.records = new Map();
    this.cleared = new Map();
    this.emailCounts = new Map();
    this.lastPersistError = '';
    this.load();
  }

  load() {
    try {
      const data = JSON.parse(readFileSync(this.file, 'utf8'));
      const rows = Array.isArray(data) ? data : data?.records;
      if (Array.isArray(rows)) {
        for (const row of rows) {
          if (!row?.id || !row?.user || !row?.restSince) continue;
          this.records.set(String(row.id), {...row, id: String(row.id), user: String(row.user), emailKey: emailKeyOf(row.user)});
        }
      }
      if (data && !Array.isArray(data) && data.cleared && typeof data.cleared === 'object') {
        for (const [key, value] of Object.entries(data.cleared)) {
          const userKey = normalize(key);
          if (!userKey || !value || typeof value !== 'object') continue;
          this.cleared.set(userKey, { at: value.at || null, job: value.job || null });
        }
      }
    } catch (error) {
      if (error?.code !== 'ENOENT') console.error('Could not read rest state', error?.code || error?.message || error);
    }
  }

  persist() {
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

  scanLatest() {
    return this.scanJobs().latest;
  }

  scanJobs() {
    const latest = new Map();
    // Only an empty, successfully listed directory has no lower bound on job age.
    let earliestCreatedAt = Infinity;
    let files = [];
    try {
      files = readdirSync(this.jobs);
    } catch {
      return { latest, earliestCreatedAt: NaN };
    }
    for (const name of files) {
      if (!name.endsWith('.json')) continue;
      let job;
      try {
        job = JSON.parse(readFileSync(join(this.jobs, name), 'utf8'));
      } catch {
        earliestCreatedAt = NaN;
        continue;
      }
      // Include every job, even queued/failed ones. An unknown age blocks pruning.
      const createdAt = typeof job?.createdAt === 'string' ? job.createdAt : '';
      earliestCreatedAt = Math.min(earliestCreatedAt, Date.parse(createdAt));
      if (!Array.isArray(job?.results)) continue;
      for (const result of job.results) {
        if (result?.state !== 'completed') continue;
        const target = result?.target || {};
        if (!['codex/gpt-6.3-astra', 'gpt-6.3-astra'].includes(target.model)) continue;
        const user = normalize(target.account) || normalize(target.accountName);
        if (!user) continue;
        const analysis = result.analysis || {};
        const samples = Array.isArray(result.samples) ? result.samples : [];
        const usedOutputs = Number(analysis.used_outputs) || 0;
        const truncatedSamples = samples.filter(sample => sample?.state === 'truncated').length;
        const probability = analysis.probability ?? null;
        const prediction = topModelOf(analysis);
        if (!prediction || !hasFullSamples({ state: result.state, usedOutputs })) continue;
        const previous = latest.get(user);
        if (!previous || createdAt >= previous.createdAt) {
          latest.set(user, {
            createdAt,
            prediction,
            usedOutputs,
            truncatedSamples,
            probability,
            job: job.id || name.slice(0, -5)
          });
        }
      }
    }
    return { latest, earliestCreatedAt };
  }

  pruneCleared(now, earliestCreatedAt) {
    const cutoff = Math.min(now - clearedRetentionMs, earliestCreatedAt);
    let changed = false;
    for (const [key, { at }] of this.cleared) {
      if (typeof at === 'string' && Date.parse(at) < cutoff) {
        this.cleared.delete(key);
        changed = true;
      }
    }
    return changed;
  }

  enforce(accounts, now = this.now(), {scan = true} = {}) {
    const { latest, earliestCreatedAt } = scan ? this.scanJobs() : {};
    let changed = scan && this.pruneCleared(now, earliestCreatedAt);
    const forcedOff = [];
    const expiredReleased = [];
    const prunedMissing = [];
    const byId = new Map();
    for (const account of accounts || []) {
      if (account?.provider !== 'codex' || account?.kind !== 'account' || !account.pin || !account.user) continue;
      byId.set(idOf(account.pin), account);
    }
    // Reserve exact pins across the entire snapshot before attempting any migration.
    this.emailCounts.clear();
    for (const account of byId.values()) {
      const email = emailKeyOf(account.user);
      this.emailCounts.set(email, (this.emailCounts.get(email) || 0) + 1);
    }
    for (const [id, account] of byId) {
      const user = normalize(account.user);
      const emailKey = emailKeyOf(user);
      let record = this.records.get(id);
      if (!record) {
        const absent = [...this.records.values()].filter(item => !byId.has(item.id));
        record = absent.find(item => normalize(item.user) === user);
        if (!record && emailKey && this.emailCounts.get(emailKey) === 1) {
          const matches = absent.filter(item => item.emailKey === emailKey);
          if (matches.length === 1) record = matches[0];
        }
        if (record) {
          this.records.delete(record.id);
          record.id = id;
          this.records.set(id, record);
          changed = true;
        }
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
      if (!record) continue;
      if (record.user !== account.user || record.emailKey !== emailKey) {
        record.user = account.user;
        record.emailKey = emailKey;
        changed = true;
      }
      // Keep the departure marker until the relay commits a successful unlock.
      if (record.missingSince && account.on === true && now - Date.parse(record.restSince) >= this.restMs) {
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
        } else if (now - Date.parse(record.missingSince) >= this.restMs) {
          this.records.delete(record.id);
          this.cleared.set(normalize(record.user), { at: new Date(now).toISOString(), job: record.job || null });
          prunedMissing.push(record);
          changed = true;
        }
      }
    }
    if (changed) this.persist();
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
    return Math.max(0, this.restMs - (now - Date.parse(record.restSince)));
  }

  remove(id, { now = this.now(), recordCleared = true, persist = true } = {}) {
    const record = this.get(id);
    if (!record) return false;
    this.records.delete(record.id);
    if (recordCleared) {
      this.cleared.set(normalize(record.user), { at: new Date(now).toISOString(), job: record.job || null });
    }
    if (persist) this.persist();
    return true;
  }

  mark(id, user, diagnosis, now = this.now()) {
    for (const key of this.clearedKeys(user)) this.cleared.delete(key);
    const record = {
      id,
      user,
      emailKey: emailKeyOf(user),
      restSince: new Date(now).toISOString(),
      markedAt: new Date(now).toISOString(),
      prediction: diagnosis?.prediction || 'gpt-5.6-luna',
      usedOutputs: diagnosis?.usedOutputs ?? null,
      probability: diagnosis?.probability ?? null,
      job: diagnosis?.job || null
    };
    this.records.set(id, record);
    this.persist();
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
      const remainingMs = Math.max(0, this.restMs - (now - Date.parse(record.restSince)));
      list.push({
        id: record.id,
        short: record.id.slice(0, 6),
        email: emailOf(record.user),
        present: Boolean(entry),
        on,
        proxyIsolated: isolatedSet.has(normalize(record.user)),
        restSince: record.restSince,
        markedAt: record.markedAt || record.restSince,
        missingSince: record.missingSince || null,
        prediction: record.prediction || 'gpt-5.6-luna',
        usedOutputs: record.usedOutputs ?? null,
        probability: record.probability ?? null,
        job: record.job || null,
        remainingMs,
        canRelease: remainingMs === 0
      });
    }
    return list.sort((a, b) => Date.parse(a.restSince) - Date.parse(b.restSince));
  }
}
