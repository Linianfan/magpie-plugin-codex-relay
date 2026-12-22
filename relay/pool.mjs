import { assess, evidenceState, newQuality, recordEvidence, modelName } from './evidence.mjs';
import { emailOf, normalize } from './rest.mjs';
import { createHash } from 'node:crypto';

export const digest = value => createHash('sha256').update(value).digest('hex');
const MIN = 60000;
const MAX_WAIT = 60000;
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
  return model === 'gpt-6.3-astra' ? [model] : [];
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
    else if (/token_revoked|sign-in has expired|invalidated oauth|sign in again/i.test(String(q?.error || q?.readError || ''))) reason = 'login';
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

export class Pool {
  constructor({ now = Date.now, maxWait = MAX_WAIT, save = () => {}, restored = {}, disableAccount = null, isRested = null } = {}) {
    this.now = now;
    this.isRested = isRested;
    this.save = save;
    this.disableAccount = disableAccount;
    this.disablePending = new Set();
    this.disabledIds = new Set();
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
    this.totals = new Map(Object.entries(restored.__hours || {}).filter(([hour]) =>
      Number.isInteger(Number(hour)) && Number(hour)>Math.floor(now()/3600000)-168));
    this.pauses = new Map(Object.entries(restored).filter(([key, until]) =>
      /^(all|[0-9a-f]{12})$/.test(key) && Number.isFinite(until) && until > now()));
  }

  replace(accounts, cards, blockedIds) {
    const next = snapshot(accounts, cards, this.now());
    for (const account of next) {
      if (blockedIds?.has(account.id)) {
        account.enabled = false;
        account.reason = 'off';
        continue;
      }
      if (account.enabled) this.disabledIds.delete(account.id);
      else if (this.disabledIds.has(account.id)) account.reason = 'off';
    }
    this.entries = new Map(next.map(a => [a.id, a]));
    for (const [id, m] of this.metrics) {
      if (!this.entries.has(id) && m.active === 0) this.metrics.delete(id);
    }
    for (const { id } of next) {
      if (!this.metrics.has(id)) this.metrics.set(id, {
        active: 0, assigned: 0, ok: 0, errors: 0, cancelled: 0,
        elapsed: 0, last: 0, finish: 0, sticky: 0, cache: 0
      });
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

  evidence(id,model) {
    return this.quality.get(id+':'+modelName(model));
  }

  qualityState(id,model='gpt-6.3-astra') {
    return evidenceState(this.evidence(id,model),this.now());
  }

  track(id,job,result,ms) {
    const now=this.now();
    const evidence=assess(job.model,job.effort,result.quality);
    const success=result.status>=200 && result.status<300 && !result.incomplete && !result.failed;
    const hour=String(Math.floor(now/3600000));
    for (const key of this.totals.keys()) if (+key <= +hour-168) this.totals.delete(key);
    const totals=this.totals.get(hour) || {calls:0,ok:0,failed:0,cancelled:0,incomplete:0,observed:0,mismatch:0,conflict:0,effort:0,ms:0};
    totals.calls++;
    if (success) {
      totals.ok++;
      totals.ms+=ms;
      if (evidence.identity!=='unknown') totals.observed++;
      if (evidence.identity==='mismatch') totals.mismatch++;
      if (evidence.identity==='conflict') totals.conflict++;
      if (evidence.effortMismatch) totals.effort++;
      const key=id+':'+evidence.asked;
      const record=this.quality.get(key) || newQuality();
      recordEvidence(record,evidence,now);
      this.quality.set(key,record);
    } else if (result.status===499) totals.cancelled++;
    else if (result.incomplete) totals.incomplete++;
    else totals.failed++;
    this.totals.set(hour,totals);
    return evidence;
  }

  canHandle(model) {
    const names = new Set(modelNames(model));
    return [...this.entries.values()].some(account =>
      [...account.models].some(name => names.has(name)));
  }

  markSyncFailed() {
    this.failedSync = true;
    this.lastSync = 0;
    this.drain();
  }

  healthy() { return this.lastSync > 0 && this.now() - this.lastSync < 45000; }
  delay(key) { return Math.max(0, (this.pauses.get(key) || 0) - this.now()); }
  pause(key, ms) {
    this.pauses.set(key, this.now() + Math.max(ms, this.delay(key)));
    this.save(this.persist());
  }
  markOff(id, reason = 'off') {
    const account = this.entries.get(id);
    if (!account) return;
    account.enabled = false;
    account.reason = reason;
    this.drain();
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
  state(a, model='gpt-6.3-astra') {
    if (this.isRested?.(a)) return 'off';
    if (a.reason) return a.reason;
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
    const names = new Set(modelNames(job.model));
    const parent = this.lookup(job.previous);
    const preferred = parent || this.lookup(job.session);
    if (job.previous && !parent) throw problem(409,'response_owner_unknown');
    const candidates = [...this.entries.values()].filter(a =>
      [...a.models].some(name => names.has(name)) &&
      a.id !== job.exclude &&
      (!parent || a.id === parent));
    if (!candidates.length) throw problem(503,parent?'response_owner_unavailable':'no_matching_account');
    const allowed = candidates.filter(a => {
      const usage = quotaUsage(a);
      return ['ready','busy'].includes(this.state(a,job.model)) &&
        Number.isFinite(usage) && usage < (job.evaluation ? WARNING_LIMIT : SOFT_LIMIT);
    });
    if (!allowed.length) {
      const held=candidates.filter(a=>this.state(a,job.model)==='quarantined');
      if (held.length) throw problem(503,'model_identity_hold',Math.max(1,Math.ceil(Math.min(...held.map(a=>this.evidence(a.id,job.model).until-this.now()))/1000)));
      if (candidates.some(a => this.state(a,job.model) === 'unknown')) throw problem(503,'quota_read_unavailable',15);
      if (candidates.every(a => a.reason === 'login')) throw problem(503,'magpie_sign_in_required');
      const retry = candidates.map(a => Math.max(a.reset - this.now(), this.delay(a.id))).filter(ms => ms > 0);
      throw problem(503, 'quota_protection_wait',
        retry.length ? Math.ceil(Math.min(...retry) / 1000) : 15);
    }
    const free = allowed.filter(account => this.metrics.get(account.id).active === 0);
    if (!free.length && job.evaluation) throw problem(503,'evaluation_busy');
    if (!free.length) return;
    const affinity = free.find(account=>account.id===preferred);
    const score = a => this.metrics.get(a.id).finish + a.used / 100;
    const account = affinity || free.sort((a,b) => score(a) - score(b) ||
      this.metrics.get(a.id).last - this.metrics.get(b.id).last)[0];
    const m = this.metrics.get(account.id);
    const floor = Math.min(...allowed.map(a => this.metrics.get(a.id).finish));
    m.finish = Math.max(m.finish, floor) + 1 + account.used / 100;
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
        this.disabledIds.add(account.id);
        const current = this.entries.get(account.id);
        if (current) {
          current.enabled = false;
          current.reason = 'off';
        }
        this.drain();
      })
      .catch(error => {
        console.error('Magpie account disable failed', account.id.slice(0, 6), status,
          error?.code || error?.message || error);
      })
      .finally(() => this.disablePending.delete(account.id));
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
    if (status >= 200 && status < 300 && !result.incomplete && !result.failed) {
      m.ok++;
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
    if (!(status===429 || status===529 || status>=500 || status===401 || status===403)) this.save(this.persist());
    this.history.unshift({time:this.now(), id:id.slice(0,6), status, ms, affinity, cached,
      incomplete:Boolean(result.incomplete),evaluation:Boolean(job.evaluation),evidence,toolCount:job.toolCount ?? 0});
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
        return {id:a.id.slice(0,6), email:a.email || '', state:this.state(a), short:a.short, week:a.week, reset:a.reset,
          until:this.pauses.get(a.id) || 0, readAt:a.readAt, active:m.active, assigned:m.assigned,
          ok:m.ok, errors:m.errors, cancelled:m.cancelled, cached:m.cache,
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
