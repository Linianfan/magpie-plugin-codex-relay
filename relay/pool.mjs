import { assess, evidenceState, newQuality, recordEvidence, modelName } from './evidence.mjs';
import { emailOf, normalize, isLoginRevokedSignal } from './rest.mjs';
import { createHash } from 'node:crypto';

export const digest = value => createHash('sha256').update(value).digest('hex');
const MIN = 60000;
const MAX_WAIT = 60000;
export const MAX_RETRY_MS = 24 * 60 * MIN;
const MAX_QUEUE = 32;
const QUOTA_AGE = 30 * MIN;
const WARNING_LIMIT = 80;
const SOFT_LIMIT = 85;
const HARD_LIMIT = 95;
const idOf = pin => digest(pin).slice(0, 12);
const problem = (status, code, wait = 0) => Object.assign(new Error(code), { status, code, wait });
export { problem };

const modelNames = model => {
  if (typeof model !== 'string' || model.length === 0) return [];
  if (model.startsWith('codex/')) return [model, model.slice(6)];
  return model === 'gpt-6.3-astra' ? [model, 'codex/' + model] : [];
};

export function pickPreferredQuotaCard(existing, candidate) {
  if (!existing) return candidate;
  const exAt = Date.parse(existing.readAt) || 0;
  const caAt = Date.parse(candidate.readAt) || 0;
  if (exAt !== caAt) return caAt > exAt ? candidate : existing;
  const exErr = Boolean(existing.error || existing.readError);
  const caErr = Boolean(candidate.error || candidate.readError);
  return caErr && !exErr ? existing : candidate;
}

export function deduplicateCodexCards(cards) {
  const quotas = new Map();
  for (const q of cards || []) {
    if (q?.provider !== 'codex' || !q.user) continue;
    const key = normalize(q.user);
    if (key) quotas.set(key, pickPreferredQuotaCard(quotas.get(key), q));
  }
  return quotas;
}

function quotaUsage(a) {
  if (Number.isFinite(a.short)) return a.short;
  if (Number.isFinite(a.week)) return a.week;
  return Number.isFinite(a.used) ? a.used : null;
}

export function snapshot(accounts, cards, now) {
  const quotas = cards instanceof Map ? cards : deduplicateCodexCards(cards);
  const list = [];
  for (const a of accounts) {
    if (a.provider !== 'codex' || a.kind !== 'account' || !/^codex\/[!-~]+$/.test(a.pin)) continue;
    const q = quotas.get(normalize(a.user));
    const windows = Array.isArray(q?.windows) ? q.windows.map(w => w ?? {}) : [];
    const short = windows.find(w => w.name === '5 hours');
    const week = windows.find(w => w.name === '7 days');
    const readAt = Date.parse(q?.readAt) || 0;
    let reason = '';
    if (a.on !== true) reason = 'off';
    else if (a.lapsed === true || isLoginRevokedSignal(q?.error) || isLoginRevokedSignal(q?.readError)) reason = 'login';
    else if (q?.held || windows.some(w => w.used >= 100)) reason = 'quota';
    else if (!q || q.error || q.readError || !windows.length || windows.some(w => !Number.isFinite(w.used) || w.used < 0)
      || readAt < now - QUOTA_AGE) reason = 'unknown';
    list.push({
      id: idOf(a.pin), pin: a.pin, user: a.user, email: emailOf(a.user), enabled: a.on === true,
      models: new Set(a.models || []), reason, readAt,
      short: short?.used ?? null, week: week?.used ?? null,
      reset: Math.max(0, ...windows.filter(w => w.used >= 100).map(w => Date.parse(w.resetsAt) || 0)),
      used: Math.max(0, ...windows.map(w => Number(w.used) || 0))
    });
  }
  return list;
}

const hourFields = ['calls','ok','failed','cancelled','incomplete','observed','mismatch','conflict','effort','ms'];
const successful = result => result.status >= 200 && result.status < 300 &&
  !result.incomplete && !result.failed && !result.observationError;
function hourTotals(row = {}) {
  const totals = {};
  for (const field of hourFields) {
    const value = row[field];
    totals[field] = Number.isSafeInteger(value) && value >= 0 ? value : 0;
  }
  return totals;
}

export class Pool {
  constructor({ now = Date.now, maxWait = MAX_WAIT, save = null, restored = {}, disableAccount = null, isRested = null } = {}) {
    this.now = now;
    this.isRested = isRested;
    this.save = save;
    this.saveTimer = null;
    this.dirty = false;
    this.disableAccount = disableAccount;
    this.disablePending = new Set();
    this.syncSeq = 0;
    this.disabledIds = new Map();
    this.reservations = new Map();
    this.maxWait = maxWait;
    this.entries = new Map();
    this.metrics = new Map();
    this.sticky = new Map();
    this.waiting = [];
    this.history = [];
    this.created = now();
    this.lastSync = 0;
    this.failedSync = false;
    this.quality = new Map(Object.entries(restored.__evidenceV2 || {}).filter(([key,record]) =>
      /^[a-f0-9]{12}:[a-z0-9._/-]{1,96}$/.test(key) && record && Array.isArray(record.mismatchTimes)));
    this.totals = new Map();
    const current = Math.floor(this.created / 3600000);
    const hours = restored.__hours;
    if (hours && typeof hours === 'object' && !Array.isArray(hours)) {
      for (let hour = Math.max(0, current - 167); hour <= current; hour++) {
        const row = hours[hour];
        if (row && typeof row === 'object' && !Array.isArray(row)) this.totals.set(String(hour), hourTotals(row));
      }
    }
    this.pauses = new Map(Object.entries(restored).filter(([key, until]) =>
      /^(all|[0-9a-f]{12})$/.test(key) && Number.isFinite(until) && until > this.created)
      .map(([key, until]) => [key, Math.min(until, this.created + MAX_RETRY_MS)]));
  }

  alignClocks(accounts) {
    const metrics = accounts.map(a => this.metrics.get(a.id));
    const live = metrics.filter(m => !m.rejoining && Number.isFinite(m.finish) && m.finish > 0);
    const floor = live.length ? Math.min(...live.map(m => m.finish)) : 0;
    for (const m of metrics) {
      if (!Number.isFinite(m.finish) || m.finish <= 0) m.finish = floor;
      else if (m.rejoining) m.finish = Math.max(m.finish, floor);
      m.rejoining = false;
    }
  }

  replace(accounts, cards, blockedIds, snapshotSeq = ++this.syncSeq) {
    this.syncSeq = Math.max(this.syncSeq, snapshotSeq);
    const next = snapshot(accounts, cards, this.now());
    const previous = this.entries;
    const uniqueByUser = entries => {
      const result = new Map();
      const duplicates = new Set();
      for (const entry of entries.values()) {
        const user = normalize(entry.user);
        if (!user || duplicates.has(user)) continue;
        if (result.has(user)) {
          result.delete(user);
          duplicates.add(user);
        } else result.set(user, entry);
      }
      return result;
    };
    const oldByUser = uniqueByUser(previous);
    const newByUser = uniqueByUser(new Map(next.map(entry => [entry.id, entry])));
    for (const [user, oldEntry] of oldByUser) {
      if (newByUser.has(user)) {
        const newEntry = newByUser.get(user);
        if (newEntry.id !== oldEntry.id && !this.reservations.has(newEntry.id)) {
          const owner = this.reservations.get(oldEntry.id);
          if (owner) {
            this.reservations.delete(oldEntry.id);
            owner.id = newEntry.id;
            owner.user = newEntry.user;
            owner.email = newEntry.email;
            this.reservations.set(newEntry.id, owner);
          }
          const metric = this.metrics.get(oldEntry.id);
          if (metric && !this.metrics.has(newEntry.id)) this.metrics.set(newEntry.id, metric);
          const disabled = this.disabledIds.get(oldEntry.id);
          if (disabled && !this.disabledIds.has(newEntry.id)) this.disabledIds.set(newEntry.id, disabled);
          const paused = this.pauses.get(oldEntry.id);
          if (paused && !this.pauses.has(newEntry.id)) this.pauses.set(newEntry.id, paused);
        }
      }
    }
    for (const account of next) {
      const disabled = this.disabledIds.get(account.id);
      if (disabled && snapshotSeq > disabled.disableSeq) {
        // A locally forced off or a missing on flag is not an upstream acknowledgement.
        if (!account.enabled && accounts.some(a => a.pin === account.pin && a.on === false)) {
          disabled.observedOff = Math.max(disabled.observedOff, snapshotSeq);
        } else if (account.enabled && disabled.observedOff && snapshotSeq > disabled.observedOff) {
          this.disabledIds.delete(account.id);
        } else if (account.enabled && disabled.disableFailed &&
            this.now() >= disabled.retryAt && account.readAt > disabled.failedAt &&
            quotaUsage(account) < SOFT_LIMIT) {
          this.disabledIds.delete(account.id);
        }
      }
      if (blockedIds?.has(account.id) || this.disabledIds.has(account.id)) {
        account.enabled = false;
        account.reason = 'off';
      }
    }
    const available = [];
    for (const a of next) {
      if (!this.metrics.has(a.id)) this.metrics.set(a.id, {
        active: 0, assigned: 0, ok: 0, errors: 0, cancelled: 0,
        elapsed: 0, last: 0, lastSuccessfulAt: 0, finish: 0, sticky: 0, cache: 0
      });
      const metric = this.metrics.get(a.id);
      if (!this.entries.has(a.id) || this.entries.get(a.id).reason) metric.rejoining = true;
      if (a.reason || quotaUsage(a) >= SOFT_LIMIT || this.delay(a.id) || this.isRested?.(a) ||
          this.disablePending.has(a.id) || this.reservations.has(a.id) || this.qualityState(a.id) === 'quarantined') {
        metric.rejoining = true;
      } else available.push(a);
    }
    this.alignClocks(available);
    this.entries = new Map(next.map(a => [a.id, a]));
    for (const [id, owner] of this.reservations) {
      const entry = this.entries.get(id);
      if (!entry?.enabled || normalize(entry.user) !== normalize(owner.user)) this.reservations.delete(id);
    }
    for (const [id, m] of this.metrics) {
      if (!this.entries.has(id) && m.active === 0) this.metrics.delete(id);
    }
    for (const [key,record] of this.quality) {
      if (!record.last || this.now()-record.last.time>7*24*60*MIN) this.quality.delete(key);
    }
    this.lastSync = this.now();
    this.failedSync = false;
    this.drain();
  }

  persist() {
    return {
      ...Object.fromEntries([...this.pauses].filter(([, until]) => until > this.now())),
      __evidenceV2:Object.fromEntries(this.quality),
      __hours:Object.fromEntries(this.totals),
    };
  }

  scheduleSave(immediate = false) {
    if (!this.save) return;
    this.dirty = true;
    if (immediate) return this.flush();
    // Bound the delay even under continuous traffic. Build the snapshot only at flush.
    if (this.saveTimer) return;
    this.saveTimer = setTimeout(() => this.flush(), 1500);
    this.saveTimer.unref?.();
  }

  flush() {
    clearTimeout(this.saveTimer);
    this.saveTimer = null;
    if (this.dirty && this.save(this.persist()) !== false) this.dirty = false;
  }

  evidence(id,model) {
    return this.quality.get(id+':'+modelName(model));
  }

  qualityState(id,model='gpt-6.3-astra') {
    return evidenceState(this.evidence(id,model),this.now());
  }

  track(id,job,result,ms) {
    const now=this.now();
    const evidence=assess(job.model,job.effort,result.quality);
    const hour=String(Math.floor(now/3600000));
    for (const key of this.totals.keys()) if (+key <= +hour-168) this.totals.delete(key);
    const totals = this.totals.get(hour) || hourTotals();
    let urgent = false;
    totals.calls++;
    if (successful(result)) {
      totals.ok++;
      totals.ms+=ms;
      if (evidence.identity!=='unknown') totals.observed++;
      if (evidence.identity==='mismatch') totals.mismatch++;
      if (evidence.identity==='conflict') totals.conflict++;
      if (evidence.effortMismatch) totals.effort++;
      const key=id+':'+evidence.asked;
      const record=this.quality.get(key) || newQuality();
      // Persist both advances and resets of the quarantine streak across restarts.
      urgent = evidence.identity === 'mismatch' || record.mismatchTimes.length > 0;
      recordEvidence(record,evidence,now);
      this.quality.set(key,record);
    } else if (result.status===499) totals.cancelled++;
    else if (result.incomplete) totals.incomplete++;
    else totals.failed++;
    for (const field of hourFields) totals[field] = Math.min(totals[field], Number.MAX_SAFE_INTEGER);
    this.totals.set(hour,totals);
    this.scheduleSave(urgent);
    return evidence;
  }

  canHandle(model) {
    return [...this.entries.values()].some(account => this.supportsModel(account, model));
  }

  supportsModel(entry, model) {
    return modelNames(model).some(name => entry.models.has(name));
  }

  markSyncFailed() {
    this.failedSync = true;
    this.lastSync = 0;
    this.drain();
  }

  healthy() { return this.lastSync > 0 && this.now() - this.lastSync < 45000; }
  delay(key) { return Math.max(0, (this.pauses.get(key) || 0) - this.now()); }
  pause(key, ms) {
    if (!Number.isFinite(ms) || ms < 0) return;
    this.pauses.set(key, this.now() + Math.min(MAX_RETRY_MS, Math.max(ms, this.delay(key))));
    const metric = this.metrics.get(key);
    if (metric && ms > 0) metric.rejoining = true;
    this.scheduleSave(true);
  }
  markOff(id, reason = 'off') {
    const account = this.entries.get(id);
    if (!account) return;
    account.enabled = false;
    account.reason = reason;
    this.drain();
  }
  clearOff(id, reason = 'off') {
    const account = this.entries.get(id);
    if (!account || (reason && account.reason !== reason)) return false;
    account.enabled = true;
    account.reason = '';
    this.drain();
    return true;
  }

  remember(key, id, ms) {
    if (!key) return;
    this.sticky.delete(key);
    this.sticky.set(key, { id, until: this.now() + ms });
    if (this.sticky.size > 8192) this.sticky.delete(this.sticky.keys().next().value);
  }
  lookup(key) {
    const x = this.sticky.get(key);
    return x && this.now() < x.until ? x.id : undefined;
  }
  reserve(test) {
    if (this.reservations.has(test.id) || this.metrics.get(test.id)?.active) return false;
    this.reservations.set(test.id, test);
    const metric = this.metrics.get(test.id);
    if (metric) metric.rejoining = true;
    return true;
  }
  unreserve(test) {
    if (this.reservations.get(test.id) !== test) return;
    this.reservations.delete(test.id);
    this.drain();
  }
  state(a, model='gpt-6.3-astra', owner) {
    if ((!owner?.audioVerify && this.isRested?.(a)) || this.disablePending.has(a.id) || this.disabledIds.has(a.id)) return 'off';
    if (this.reservations.has(a.id) && this.reservations.get(a.id) !== owner) return 'busy';
    if (a.reason && !(owner?.audioVerify && a.reason === 'audio_verify')) return a.reason;
    if (this.now() - a.readAt > QUOTA_AGE) return 'unknown';
    if (this.delay(a.id)) return 'cooling';
    if (this.metrics.get(a.id).active) return 'busy';
    const usage = quotaUsage(a);
    if (usage >= HARD_LIMIT) return 'hard_protected';
    if (usage >= SOFT_LIMIT) return 'protected';
    if (this.delay('all')) return 'paused';
    if (this.qualityState(a.id,model)==='quarantined') return 'quarantined';
    return 'ready';
  }

  pick(job) {
    if (!this.healthy()) throw problem(503, 'pool_not_synced', 5);
    if (this.delay('all')) throw problem(503, 'upstream_backoff', Math.ceil(this.delay('all') / 1000));
    const parent = this.lookup(job.previous);
    const preferred = parent || this.lookup(job.session);
    if (job.previous && !parent) throw problem(409,'response_owner_unknown');
    // Owner and replay constraints limit selection, never the baseline for a returning account.
    const matches = [...this.entries.values()].filter(a => this.supportsModel(a, job.model));
    const eligible = a => a.id !== job.exclude && (!parent || a.id === parent);
    const schedulable = matches.filter(a => {
      const usage = quotaUsage(a);
      const state = this.state(a,job.model);
      if (!['ready','busy'].includes(state)) {
        this.metrics.get(a.id).rejoining = true;
        return false;
      }
      return Number.isFinite(usage) && usage < (job.evaluation ? WARNING_LIMIT : SOFT_LIMIT);
    });
    const allowed = schedulable.filter(eligible);
    if (!allowed.length) {
      const candidates = matches.filter(eligible);
      if (!candidates.length) throw problem(503,parent?'response_owner_unavailable':'no_matching_account');
      const held=candidates.filter(a=>this.state(a,job.model)==='quarantined');
      if (held.length) throw problem(503,'model_identity_hold',Math.max(1,Math.ceil(Math.min(...held.map(a=>this.evidence(a.id,job.model).until-this.now()))/1000)));
      if (candidates.some(a => this.state(a,job.model) === 'unknown')) throw problem(503,'quota_read_unavailable',15);
      if (candidates.every(a => a.reason === 'login')) throw problem(503,'magpie_sign_in_required');
      const retry = candidates.map(a => Math.max(a.reset - this.now(), this.delay(a.id))).filter(ms => ms > 0);
      throw problem(503, 'quota_protection_wait',
        retry.length ? Math.ceil(Math.min(...retry) / 1000) : 15);
    }
    const free = allowed.filter(account => !this.reservations.has(account.id) && this.metrics.get(account.id).active === 0);
    if (!free.length && job.evaluation) throw problem(503,'evaluation_busy');
    if (!free.length) return;
    const affinity = free.find(account=>account.id===preferred);
    this.alignClocks(schedulable.filter(a => !this.reservations.has(a.id)));
    const score = a => {
      const effectiveUsage = quotaUsage(a);
      return this.metrics.get(a.id).finish + effectiveUsage / 100;
    };
    const account = affinity || free.sort((a,b) => score(a) - score(b) ||
      this.metrics.get(a.id).last - this.metrics.get(b.id).last)[0];
    const m = this.metrics.get(account.id);
    m.finish = score(account) + 1;
    m.active++;
    m.assigned++;
    m.last = this.now();
    if (affinity) m.sticky++;
    return { id: account.id, pin: account.pin, user: account.user, started: m.last, affinity: Boolean(affinity), job };
  }

  acquire(job, signal) {
    return new Promise((resolve,reject) => {
      if (signal.aborted) return reject(problem(499, 'cancelled'));
      if (this.waiting.length >= MAX_QUEUE) return reject(problem(503, 'queue_full', 5));
      const cancel = () => finish(problem(499, 'cancelled'));
      const timer = setTimeout(() => finish(problem(503, 'queue_timeout', 5)), this.maxWait);
      const finish = (error, lease) => {
        clearTimeout(timer);
        signal.removeEventListener('abort',cancel);
        const i = this.waiting.indexOf(request);
        if (i >= 0) this.waiting.splice(i,1);
        if (error) reject(error);
        else resolve(lease);
      };
      const request = { job, finish };
      signal.addEventListener('abort',cancel,{once:true});
      this.waiting.push(request);
      this.drain();
    });
  }
  disableInMagpie(account, status) {
    if (!this.disableAccount || !account?.user) return;
    if (this.disabledIds.has(account.id) || this.disablePending.has(account.id)) return;
    this.disablePending.add(account.id);
    Promise.resolve()
      .then(() => this.disableAccount(account, status))
      .then(() => {
        this.disabledIds.set(account.id, { disableSeq: this.syncSeq, observedOff: 0 });
        const current = this.entries.get(account.id);
        if (current) {
          current.enabled = false;
          current.reason = 'off';
        }
        this.drain();
      })
      .catch(error => {
        const now = this.now();
        const resetAt = this.entries.get(account.id)?.reset || 0;
        const retryWait = resetAt > now ? Math.min(60 * MIN, Math.max(5 * MIN, resetAt - now)) : 5 * MIN;
        this.disabledIds.set(account.id, {
          disableSeq: this.syncSeq,
          observedOff: 0,
          disableFailed: true,
          failedAt: now,
          retryAt: now + retryWait
        });
        const current = this.entries.get(account.id);
        if (current) {
          current.enabled = false;
          current.reason = 'off';
        }
        console.error('Magpie account disable failed', account.id.slice(0, 6), status,
          error?.code || error?.message || error);
      })
      .finally(() => {
        this.disablePending.delete(account.id);
        this.drain();
      });
  }
  drain() {
    for (const w of [...this.waiting]) {
      try {
        const lease = this.pick(w.job);
        if (lease) w.finish(null,lease);
      } catch (e) { w.finish(e); }
    }
  }
  release(lease, result) {
    if (lease.released) return;
    lease.released = true;
    const {id, job, started, affinity} = lease;
    const {status, retryMs = 0, response, cached = 0} = result;
    const m = this.metrics.get(id);
    const ms = Math.max(0,this.now() - started);
    m.active--;
    const evidence=this.track(id,job,result,ms);
    if (successful(result)) {
      m.ok++;
      m.lastSuccessfulAt = this.now();
      m.elapsed += ms;
      m.cache += cached;
      this.remember(job.session,id,5 * MIN);
      this.remember(response,id,60 * MIN);

    } else if (status === 499) m.cancelled++;
    else {
      m.errors++;
      if (status === 529) {
        const delay = retryMs || 60000;
        this.pause(id, delay);
      } else if (status === 429) {
        const delay = retryMs || 30000;
        this.pause(id, delay);
        if (result.accountQuota === true) {
          this.disableInMagpie({ id, user: lease.user ?? this.entries.get(id)?.user }, status);
        }
      } else if (status === 503 && retryMs) this.pause('all',retryMs);
      else if (status >= 500 || status === 401 || status === 403) this.pause(id, retryMs || 30000);
    }
    this.history.unshift({time:this.now(), id:id.slice(0,6), fullId:id, status, ms, affinity, cached,
      incomplete:Boolean(result.incomplete), failed:Boolean(result.failed), observationError:Boolean(result.observationError),
      evaluation:Boolean(job.evaluation),evidence,toolCount:job.toolCount ?? 0});
    this.history.length = Math.min(this.history.length,60);
    this.drain();
  }
  report() {
    return {
      service:'magpie-relay', started:this.created, now:this.now(), synced:this.lastSync,
      healthy:this.healthy(), refreshFailed:this.failedSync, waiting:this.waiting.length,
      backoff:this.delay('all'), history:this.history.slice(0,20),
      evidenceVersion:2, hours:Object.fromEntries(this.totals),
      warningLimit:WARNING_LIMIT, softLimit:SOFT_LIMIT, hardLimit:HARD_LIMIT,
      accounts:[...this.entries.values()].map(a => {
        const m=this.metrics.get(a.id);
        const record=this.evidence(a.id,'gpt-6.3-astra');
        return {id:a.id.slice(0,6), fullId:a.id, email:a.email || '', state:this.state(a), short:a.short, week:a.week, reset:a.reset,
          until:this.pauses.get(a.id) || 0, readAt:a.readAt, active:m.active, assigned:m.assigned,
          ok:m.ok, lastSuccessfulAt:m.lastSuccessfulAt, errors:m.errors, cancelled:m.cancelled, cached:m.cache,
          latency:m.ok ? Math.round(m.elapsed/m.ok) : null, sticky:m.sticky,
          quality:this.qualityState(a.id),
          qualityUntil:record?.until || 0, lastEvidence:record?.last || null,
          qualitySamples:record?.observed || 0, missing:record?.missing || 0,
          conflicts:record?.conflicts || 0, modelMismatch:record?.mismatches || 0,
          effortMismatches:record?.effortMismatches || 0, consecutive:record?.mismatchTimes.length || 0};
      })
    };
  }
}
