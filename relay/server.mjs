import http from 'node:http';
import { readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs';
import { once } from 'node:events';
import { homedir } from 'node:os';
import { join, dirname } from 'node:path';
import { reports, evaluationLock } from './reports.mjs';
import { startSuite } from './evaluate.mjs';
import { RELAY_PORT, DATA_DIR } from './config.mjs';
import { Pool, problem, deduplicateCodexCards } from './pool.mjs';
import { getBody, prepare, Monitor, isEventStream } from './protocol.mjs';
import { RestRegistry, restIdentities, idOf, emailOf, emailKeyOf, normalize, topModelOf, hasFullSamples, decideRoundTopModel, isLoginRevokedSignal, REVOKED_REST_MS } from './rest.mjs';

export { RELAY_PORT };
const magpieTimeoutMs = 8000;
const magpieQuotaRefreshTimeoutMs = 10000;
const retryBufferLimit = 1024 * 1024;
const adminBodyLimit = 64 * 1024;
const adminBudget = 16 * adminBodyLimit;
const timedOut = error => error?.name === 'TimeoutError' || error?.name === 'AbortError';
export const REST_BLACKHOLE_PROXY = process.env.CODEX_RELAY_REST_PROXY || 'http://127.0.0.1:9';
const methods = new Set(['POST /v1/responses','POST /v1/chat/completions','POST /v1/responses/compact','GET /v1/models']);
const host = '127.0.0.1';
const dashboard = new URL('./dashboard.html',import.meta.url);
const defaultMagpieConfigDir = join(homedir(), '.config', 'magpie');
const magpieWebPort = Number(process.env.MAGPIE_WEB_PORT) || 3430;
const defaultFingerprintPort = Number(process.env.FINGERPRINT_PORT) || 3488;
const defaultTestsFile = process.env.MAGPIE_RELAY_TESTS_FILE || join(DATA_DIR, 'tests.json');
const defaultContinuationFile = join(DATA_DIR, 'continuations.json');
const jobTimeoutMs = 20 * 60000;
const roundTimeoutMs = 45 * 60000;
const isPendingJob = test => test.state === 'running' || test.state === 'queued';
const hop = ['connection','keep-alive','transfer-encoding','proxy-authenticate','proxy-authorization','te','trailer','upgrade','host','cookie','set-cookie','chatgpt-account-id','x-magpie-account','x-relay-evaluation','forwarded','x-forwarded-for'];

const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value);

function loadState(file, name, validate) {
  try {
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(file)));
    if (!isRecord(value) || !validate(value)) throw new Error('invalid_state');
    return { value, error: '' };
  } catch (error) {
    if (error.code === 'ENOENT') return { error: '' };
    const code = error.code || 'invalid_state';
    console.error('Could not load', name, code);
    return { error: name + '_load_failed:' + code };
  }
}

function writeJsonAtomic(file, data) {
  mkdirSync(dirname(file), {recursive: true});
  const temp = `${file}.${process.pid}.tmp`;
  writeFileSync(temp, JSON.stringify(data));
  renameSync(temp, file);
}

async function getMagpieWebCookie({ configDir = defaultMagpieConfigDir, webPort = magpieWebPort, fetchImpl = fetch } = {}) {
  let key;
  try {
    key = JSON.parse(readFileSync(join(configDir, 'web-page.json'), 'utf8')).key;
  } catch {
    throw problem(503, 'magpie_web_config_unavailable');
  }
  if (typeof key !== 'string' || !key) throw problem(503, 'magpie_web_config_unavailable');
  const login = await fetchImpl('http://127.0.0.1:' + webPort + '/?k=' + encodeURIComponent(key), {
    redirect: 'manual',
    signal: AbortSignal.timeout(magpieTimeoutMs)
  });
  const rawCookies = typeof login.headers.getSetCookie === 'function'
    ? login.headers.getSetCookie()
    : (login.headers.get('set-cookie') ? [login.headers.get('set-cookie')] : []);
  const cookie = rawCookies.map(value => value.split(';')[0]).join('; ');
  if (!cookie) throw problem(503, 'magpie_web_auth_failed');
  return cookie;
}

export async function refreshMagpieAccountQuota(account, { configDir = defaultMagpieConfigDir, webPort = magpieWebPort, fetchImpl = fetch } = {}) {
  if (!account?.user) throw problem(400, 'missing_account_user');
  const cookie = await getMagpieWebCookie({ configDir, webPort, fetchImpl });
  const response = await fetchImpl('http://127.0.0.1:' + webPort + '/api/usage/quotas/refresh?provider=codex&user=' + encodeURIComponent(account.user), {
    method: 'POST',
    redirect: 'error',
    headers: { 'content-type': 'application/json', cookie },
    body: '{}',
    signal: AbortSignal.timeout(magpieQuotaRefreshTimeoutMs)
  });
  if (!response.ok) throw problem(503, 'magpie_quota_refresh_failed');
  return true;
}

async function magpieAccountPost(path, body) {
  const cookie = await getMagpieWebCookie();
  const response = await fetch('http://127.0.0.1:' + magpieWebPort + path, {
    method: 'POST',
    redirect: 'error',
    headers: {'content-type': 'application/json', cookie},
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(magpieTimeoutMs)
  });
  if (!response.ok) throw problem(503, 'magpie_web_action_failed');
  return true;
}

export function computeRestAccountProxies(existingAccountProxies, restUsers, blackholeProxy = REST_BLACKHOLE_PROXY) {
  const current = existingAccountProxies && typeof existingAccountProxies === 'object' ? existingAccountProxies : {};
  const restSet = new Set(
    (restUsers || [])
      .map(user => String(user || '').trim().toLowerCase())
      .filter(Boolean)
  );
  const next = {};
  let changed = false;
  for (const [rawKey, value] of Object.entries(current)) {
    const key = normalize(rawKey);
    if (!key) continue;
    if (restSet.has(key) && rawKey !== key) changed = true;
    // A duplicate blackhole must not overwrite an existing custom route.
    if (value === blackholeProxy && (!restSet.has(key) || Object.hasOwn(next, key))) {
      changed = true;
      continue;
    }
    next[key] = value;
  }
  for (const key of restSet) {
    if (next[key] !== undefined && next[key] !== blackholeProxy) {
      continue;
    }
    if (next[key] !== blackholeProxy) {
      next[key] = blackholeProxy;
      changed = true;
    }
  }
  const isolatedUsers = [...restSet].filter(key => next[key] === blackholeProxy).sort();
  const unisolatedUsers = [...restSet].filter(key => next[key] !== blackholeProxy).sort();
  return { next, changed, isolatedUsers, unisolatedUsers };
}

export async function syncMagpieRestProxies(restUsers, { configDir = defaultMagpieConfigDir, webPort = magpieWebPort, blackholeProxy = REST_BLACKHOLE_PROXY, fetchImpl = fetch } = {}) {
  const cookie = await getMagpieWebCookie({ configDir, webPort, fetchImpl });
  function readProvider() {
    let data;
    try {
      data = JSON.parse(readFileSync(join(configDir, 'providers.json'), 'utf8'));
    } catch {
      throw problem(503, 'magpie_providers_config_unavailable');
    }
    const list = Array.isArray(data) ? data : data?.providers;
    const codex = Array.isArray(list) ? list.find(item => item?.id === 'codex') : null;
    if (!codex) throw problem(503, 'magpie_codex_provider_missing');
    return codex;
  }
  let codex = readProvider();
  let plan = computeRestAccountProxies(codex.accountProxies, restUsers, blackholeProxy);
  if (plan.changed) {
    const latest = readProvider();
    if (JSON.stringify(latest) !== JSON.stringify(codex)) {
      codex = latest;
      plan = computeRestAccountProxies(codex.accountProxies, restUsers, blackholeProxy);
    }
  }
  const { next, changed, isolatedUsers, unisolatedUsers } = plan;
  if (!changed) return { changed, isolatedUsers, unisolatedUsers };
  const payload = { ...codex, accountProxies: next };
  delete payload.edited;
  const response = await fetchImpl('http://127.0.0.1:' + webPort + '/api/provider/save', {
    method: 'POST',
    redirect: 'error',
    headers: { 'content-type': 'application/json', cookie },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(magpieTimeoutMs)
  });
  if (!response.ok) throw problem(503, 'magpie_proxy_sync_failed');
  return { changed: true, isolatedUsers, unisolatedUsers };
}

export async function disableMagpieAccount(account) {
  if (!account?.user) throw problem(400, 'missing_account_user');
  return magpieAccountPost('/api/login/off', {agent: 'codex', user: account.user, hours: 0});
}

export async function enableMagpieAccount(account) {
  if (!account?.user) throw problem(400, 'missing_account_user');
  return magpieAccountPost('/api/login/on', {agent: 'codex', user: account.user});
}

function headersOf(source) {
  const headers = {...source};
  for (const name of [...hop,...(source.connection || '').toLowerCase().split(',')]) delete headers[name.trim()];
  for (const name of Object.keys(headers)) if (name.startsWith('access-control-')) delete headers[name];
  return headers;
}

function json(res, status, data, wait = 0) {
  if (res.destroyed) return;
  if (res.headersSent) return res.destroy();
  if (wait) res.setHeader('retry-after',String(Math.ceil(wait)));
  res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store'});
  res.end(JSON.stringify(data));
}

async function forward(req,res,port,route,prepared,pool,signal,onAudioUnsupported,onRevoked) {
  const {job,raw,responseKey} = prepared;
  const evaluation = Boolean(req.headers['x-relay-evaluation']);
  const schedule = job && (job.model.startsWith('codex/') || pool.canHandle(job.model));
  if (schedule && pool.healthy() && !pool.canHandle(job.model)) throw problem(503,'no_matching_account');
  if (evaluation && pool.waiting.length) throw problem(503,'evaluation_busy');
  let exclude;
  for (let attempt = 0; attempt < 2; attempt++) {
    const selectedJob = {...job, exclude, evaluation};
    const lease = schedule ? await pool.acquire(selectedJob,signal) : null;
    let result = {status:502};
    let upstream;
    let monitor;
    try {
      const headers = headersOf(req.headers);
      delete headers['chatgpt-account-id'];
      delete headers.cookie;
      if (lease && (!lease.affinity || attempt > 0)) delete headers['x-codex-turn-state'];
      headers['accept-encoding'] = 'identity';
      delete headers['content-encoding'];
      delete headers['content-length'];
      if (raw) headers['content-length'] = String(raw.length);
      if (lease) headers['x-magpie-account'] = lease.pin;
      upstream = http.request({host,port,method:req.method,path:route,headers,signal});
      upstream.setTimeout(600000,() => upstream.destroy(problem(504,'upstream_idle')));
      const answer = once(upstream,'response');
      upstream.on('error',() => {});
      upstream.end(raw);
      const [source] = await answer;
      const out = headersOf(source.headers);
      const stream = isEventStream(out['content-type']);
      monitor = new Monitor(source.statusCode,out,stream);
      async function writePart(part) {
        if (!res.write(part)) {
          await once(res, 'drain', { signal: AbortSignal.any([signal, AbortSignal.timeout(60000)]) });
        }
      }

      if (lease && attempt===0 && !job.previous && !evaluation && source.statusCode===529 &&
          !monitor.result.retryMs && !stream && pool.entries.size>1) {
        const parts=[];
        let buffered = 0;
        for await (const part of source) {
          monitor.write(part);
          if (!res.headersSent && buffered + part.length <= retryBufferLimit) {
            parts.push(part);
            buffered += part.length;
            continue;
          }
          if (!res.headersSent) {
            res.writeHead(source.statusCode,out);
            for (const saved of parts) await writePart(saved);
            parts.length = 0;
          }
          await writePart(part);
        }
        result=monitor.finish();
        if (res.headersSent) {
          res.end();
          return;
        }
        const alternative=[...pool.entries.values()].some(entry=>entry.id!==lease.id &&
          pool.supportsModel(entry, job.model) && pool.state(entry,job.model)==='ready');
        if (!result.retryMs && alternative && result.status===529) {
          exclude=lease.id;
          continue;
        }
        res.writeHead(source.statusCode,out);
        res.end(Buffer.concat(parts));
        return;
      }
      if (lease) out['x-relay-slot'] = evaluation ? lease.id : lease.id.slice(0,6);
      res.writeHead(source.statusCode,out);
      for await (const part of source) {
        if (lease) monitor.write(part);
        await writePart(part);
      }
      result = monitor.finish();
      res.end();
      return;
    } catch (err) {
      if (monitor?.complete || monitor?.result.status >= 400) result = monitor.result;
      else if (signal.aborted) result.status = 499;
      upstream?.destroy();
      throw err;
    } finally {
      if (lease && job.hasAudio === true && result.audioUnsupported === true &&
          ['codex/gpt-6.3-astra','gpt-6.3-astra'].includes(job.model)) {
        onAudioUnsupported?.(lease, result);
      }
      if (lease && result.status === 401 && result.revokedLogin === true) onRevoked?.(lease, result);
      if (lease && !lease.released) pool.release(lease,{...result,response:responseKey(result.response),quality:result.quality});
    }
  }
}

const defaultAutoTestFile = process.env.MAGPIE_RELAY_AUTO_TEST_FILE || join(DATA_DIR, 'auto-test.json');
function validCooldown(data) {
  return Object.entries(data).every(([key, value]) =>
    key === '__hours' || key === '__evidenceV2' ? isRecord(value) :
      /^(all|[0-9a-f]{12})$/.test(key) && Number.isFinite(value));
}
function readInitialIsolatedUsers(configDir = defaultMagpieConfigDir, blackholeProxy = REST_BLACKHOLE_PROXY) {
  try {
    const data = JSON.parse(readFileSync(join(configDir, 'providers.json'), 'utf8'));
    const list = Array.isArray(data) ? data : data?.providers;
    const codex = Array.isArray(list) ? list.find(item => item?.id === 'codex') : null;
    const map = codex?.accountProxies || {};
    return Object.entries(map)
      .filter(([, val]) => val === blackholeProxy)
      .map(([k]) => String(k || '').trim().toLowerCase())
      .filter(Boolean);
  } catch {
    return [];
  }
}
const defaultAutoTestIntervalMs = Math.max(
  1,
  Number(process.env.CODEX_RELAY_AUTO_TEST_MINUTES) ||
    (Number(process.env.CODEX_RELAY_AUTO_TEST_HOURS) ? Number(process.env.CODEX_RELAY_AUTO_TEST_HOURS) * 60 : 30)
) * 60000;
export function createRelay({
  port=3425, configDir=defaultMagpieConfigDir, fingerprintPort=defaultFingerprintPort,
  dataDir, cooldownFile=dataDir && join(dataDir, 'cooldown.json'),
  testsFile=dataDir ? join(dataDir, 'tests.json') : defaultTestsFile,
  restFile=dataDir ? join(dataDir, 'rest.json') : undefined,
  pool, interval=15000, restInterval=15000, disableAccount=disableMagpieAccount,
  enableAccount=enableMagpieAccount, syncRestProxies=syncMagpieRestProxies, rest=new RestRegistry({file: restFile}),
  autoTestEnabled:initialAutoTestEnabled, autoTestIntervalMs=defaultAutoTestIntervalMs,
  autoTestFailCooldownMs=30*60000, autoTestTickMs=30000, continuationDelayMs=5000,
  continuationFile=dataDir ? join(dataDir, 'continuations.json') : defaultContinuationFile,
  autoTestFile=dataDir ? join(dataDir, 'auto-test.json') : defaultAutoTestFile, startTestImpl=null,
  refreshAccountQuota=refreshMagpieAccountQuota, fetchImpl=fetch, webPort=magpieWebPort, nowImpl=Date.now
}={}) {
  const cooldown = cooldownFile && !pool ? loadState(cooldownFile, 'cooldown', validCooldown) : { error: '' };
  let cooldownPersistError = '';
  pool ??= new Pool({
    now: nowImpl, restored: cooldown.value,
    save: !cooldownFile || cooldown.error ? null : state => {
      try {
        writeJsonAtomic(cooldownFile, state);
        cooldownPersistError = '';
      } catch (error) {
        cooldownPersistError = error.code || 'cooldown_persist_failed';
        console.error('Could not save cooldowns', cooldownPersistError);
        return false;
      }
    }
  });
  if (!pool.disableAccount) pool.disableAccount = disableAccount;
  let closed = false;
  const lifetime = new AbortController();
  const internalSignal = ms => AbortSignal.any([lifetime.signal, AbortSignal.timeout(ms)]);
  let refreshing;
  let timer;
  let restTimer;
  let autoTestTimer;
  let restChecking = false;
  const restDisabling = new Map();
  const restDisableNext = new Map();
  const restIsolationErrors = new Map();
  const isolatedProxyUsers = new Set(
    syncRestProxies === syncMagpieRestProxies ? readInitialIsolatedUsers(configDir) : []
  );
  const pendingMarks = new Map();
  const failedMarks = new Map();
  const audioVerifyHolds = new Map();
  const audioVerifyTimers = new Map();
  function beginIsolation(id) {
    pendingMarks.set(id, (pendingMarks.get(id) || 0) + 1);
    pool.markOff(id);
  }
  function holdFailedMark(id, user, test, kind = 'luna', diagnosis = null, at = nowImpl()) {
    const identity = currentAccountIdentity(id, user);
    failedMarks.set(identity.id, {
      id: identity.id, user: identity.user, emailKey: emailKeyOf(identity.user), test,
      kind: kind || 'luna', diagnosis, at,
      error: rest.lastPersistError || 'rest_persist_failed'
    });
    pool.markOff(identity.id);
    if (test && identity.id !== id) test.isolationPending = { id: identity.id, user: identity.user };
    return identity.id;
  }
  function currentAccountIdentity(id, user, fallback) {
    const wanted = normalize(user);
    const exact = lastAccounts.get(id);
    if (exact && normalize(exact.user) === wanted) return { id, user: exact.user, account: exact };
    const matches = [...lastAccounts.values()].filter(account => normalize(account?.user) === wanted);
    if (matches.length === 1) {
      const account = matches[0];
      return { id: idOf(account.pin), user: account.user, account };
    }
    const account = exact || fallback;
    return { id, user: account?.user || user, account };
  }
  function migrateFailedMarks(identities) {
    let changed = false;
    for (const [id, { user }] of identities.byId) {
      const hold = identities.match(failedMarks, id, normalize(user));
      if (!hold || (hold.id === id && hold.user === user)) continue;
      if (hold.id !== id) {
        failedMarks.delete(hold.id);
        clearAudioVerifyHold(hold.id);
        finishMark(hold.id, id);
        // A rest-only refresh may leave the old pool snapshot in service.
        pool.markOff(hold.id);
      }
      holdFailedMark(id, user, hold.test, hold.kind, hold.diagnosis, hold.at);
      if (hold.test) {
        // Preserve the original job target and continuation key in history.
        hold.test.isolationPending = { id, user };
        changed = true;
      }
    }
    if (changed) saveTests();
  }
  function clearFailedMark(id) {
    const failed = failedMarks.get(id);
    if (!failed) return;
    failedMarks.delete(id);
    if (failed.test) {
      delete failed.test.isolationPending;
      if (failed.test.error === 'rest_persist_failed') failed.test.error = null;
      clearContinuation(failed.test.id);
      saveTests();
    }
    if (audioVerifyHolds.has(id)) clearAudioVerifyHold(id);
    finishMark(id);
  }
  function finishMark(id, moveTo) {
    const count = pendingMarks.get(id) - 1;
    if (count) pendingMarks.set(id, count);
    else pendingMarks.delete(id);
    if (moveTo) pendingMarks.set(moveTo, (pendingMarks.get(moveTo) || 0) + 1);
    else pool.drain();
  }
  const isRested = pool.isRested?.bind(pool);
  pool.isRested = entry => Boolean(pendingMarks.has(entry.id) || rest.get(entry.id) ||
    rest.hasUser(entry.user) || isolatedProxyUsers.has(normalize(entry.user)) ||
    audioVerifyHolds.has(entry.id) ||
    (failedMarks.size && [...failedMarks.values()].some(hold => normalize(hold.user) === normalize(entry.user))) ||
    isRested?.(entry));
  let proxySyncChain = Promise.resolve();
  let pendingTransaction = null;
  let proxySyncDirty = false;
  let syncingSignature = null;
  let restProxySyncing = false;
  let restProxySyncNext = 0;
  let restProxySyncError = '';
  let lastRestSignature = null;
  let lastAccounts = new Map();
  const validTests = data => Array.isArray(data.tests) &&
    data.tests.every(t => isRecord(t) && typeof t.id === 'string' && typeof t.state === 'string');
  const history = loadState(testsFile, 'tests', validTests);
  const pendingFile = testsFile + '.pending';
  const pending = loadState(pendingFile, 'tests_pending', validTests);
  let tests = pending.value?.tests ?? history.value?.tests ?? [];
  let testsPersistError = pending.value ? 'tests_persist_failed' : '';
  let dispatchingTest;
  const completedJobs = new Set();
  for (const test of tests) {
    if (isPendingJob(test)) {
      if (!test.jobId) test.error = 'fingerprint_job_unconfirmed';
      pool.reserve(test);
      if (test.audioVerify && !isClearedTest(test) && !rest.get(test.id)) {
        audioVerifyHolds.set(test.id, { id: test.id, user: test.user, pin: null, account: { id: test.id, user: test.user }, started: true });
      }
    } else if (test.jobId) completedJobs.add(test.jobId);
    if (test.isolationPending && test.roundVerdict?.isLuna && !isClearedTest(test)) {
      const { id, user } = test.isolationPending.id ? test.isolationPending : test;
      if (failedMarks.has(id)) continue;
      beginIsolation(id);
      holdFailedMark(id, user, test);
    }
  }
  let testTimer;
  let testPolling = false;
  const setting = loadState(autoTestFile, 'auto_test', data => typeof data.enabled === 'boolean');
  let autoTestEnabled = !setting.error && (initialAutoTestEnabled ?? setting.value?.enabled ??
    (process.env.CODEX_RELAY_AUTO_TEST !== '0'));
  let testDispatchLock = false;
  function testBusy() {
    if (testDispatchLock) return true;
    // An injected runner can update its job object independently of polling.
    if (startTestImpl && !testPolling) {
      for (const owner of pool.reservations.values()) if (!isPendingJob(owner)) pool.unreserve(owner);
    }
    return tests.some(isPendingJob);
  }
  let autoTestLastRunAt = 0;
  let autoTestLastTarget = null;
  let autoTestLastError = '';
  const knownAccountIds = new Set(
    !setting.error && Array.isArray(setting.value?.knownAccountIds)
      ? setting.value.knownAccountIds.filter(id => typeof id === 'string' && /^[a-f0-9]{12}$/.test(id))
      : []
  );
  let emptyAccountReads = 0;
  const newlyJoinedIds = new Set(
    !setting.error && Array.isArray(setting.value?.newlyJoinedIds)
      ? setting.value.newlyJoinedIds.filter(id => typeof id === 'string' && /^[a-f0-9]{12}$/.test(id) && !rest.get(id))
      : []
  );
  const continuationRounds = new Map();
  let continuationError = '';
  let continuationLoadError = '';
  let continuationTimer;
  let hasSyncedOnce = knownAccountIds.size > 0;
  function persistAutoTestState() {
    if (setting.error) return false;
    try {
      writeJsonAtomic(autoTestFile, {
        enabled: autoTestEnabled,
        updatedAt: new Date(nowImpl()).toISOString(),
        knownAccountIds: [...knownAccountIds],
        newlyJoinedIds: [...newlyJoinedIds]
      });
      return true;
    } catch {
      return false;
    }
  }
  loadContinuations();
  recoverPendingContinuations();
  let fingerprintToken = '';
  let adminBytes = 0;
  let inflight = 0;
  let bytes = 0;
  let omitted = 0;
  let audioRejects = 0;
  let quotaStats = { quotaErrors: 0, restBlockedQuotaCount: 0, restTotalCount: rest.records.size };
  let evaluation;
  let evaluationError='';
  const reportRoot = dataDir ?? DATA_DIR;
  function evaluating() {
    if (evaluation) return true;
    try {
      const lock = evaluationLock(reportRoot);
      return Boolean(lock && !lock.stale);
    } catch {
      // Do not start a fingerprint when the fixed suite's status is unreadable.
      return true;
    }
  }
  async function metadata(path) {
    const response = await fetch('http://'+host+':'+port+'/v1/magpie/'+path,{
      redirect:'error', headers:{authorization:'Bearer magpie'}, signal:internalSignal(magpieTimeoutMs)
    });
    if (!response.ok) throw problem(503,'metadata_unavailable');
    const {data} = await response.json();
    if (!Array.isArray(data)) throw problem(503,'invalid_metadata');
    return data;
  }
  function queueRestDisable(account, id) {
    if (restDisabling.has(id) || Date.now() < (restDisableNext.get(id) || 0)) return;
    const disabling = Promise.resolve()
      .then(() => disableAccount(account))
      .then(() => {
        restDisableNext.delete(id);
        restIsolationErrors.delete(id);
      })
      .catch(error => {
        restDisableNext.set(id, Date.now() + 30000);
        const code = String(error?.code || error?.message || 'disable_failed');
        restIsolationErrors.set(id, { id: id.slice(0, 6), user: account?.user || '', code, at: Date.now() });
        console.error('Magpie rest disable failed', id.slice(0, 6), code);
      })
      .finally(() => restDisabling.delete(id));
    restDisabling.set(id, disabling);
  }
  function currentRestUsers(excluded) {
    return [...rest.records.values()]
      .filter(record => !excluded?.has(record.id))
      .map(record => record.user);
  }
  function setIsolatedUsers(users) {
    isolatedProxyUsers.clear();
    for (const user of users) {
      const key = normalize(user);
      if (key) isolatedProxyUsers.add(key);
    }
  }
  const signatureOf = users => users.map(normalize).sort().join('\n');

  function enqueueProxySync(taskFn) {
    const result = proxySyncChain.then(taskFn);
    proxySyncChain = result.catch(() => {});
    return result;
  }

  // Registry refreshes can dirty a background save, but must never see a half-committed transaction.
  function restTransaction(taskFn) {
    const result = enqueueProxySync(taskFn);
    const settled = proxySyncChain;
    pendingTransaction = settled;
    settled.then(() => {
      if (pendingTransaction === settled) pendingTransaction = null;
    });
    return result;
  }

  // Called only inside the chain, including compensation. Never enqueue recursively.
  async function saveProxiesLocked(excluded) {
    if (rest.lastLoadError) throw problem(503, rest.lastLoadError);
    const users = currentRestUsers(excluded);
    try {
      const result = await syncRestProxies?.(users, { configDir });
      const conflicts = new Set((result?.unisolatedUsers ?? []).map(normalize));
      const isolated = result?.isolatedUsers ?? (syncRestProxies ? users : []);
      setIsolatedUsers(isolated.filter(user => !conflicts.has(normalize(user))));
      lastRestSignature = signatureOf(users);
      restProxySyncError = '';
      restProxySyncNext = 0;
      if ([...lastAccounts.values()].filter(a => a.on === true).length <= 1) {
        for (const item of rest.records.values()) {
          if (isolatedProxyUsers.has(normalize(item.user))) restIsolationErrors.delete(item.id);
        }
      }
    } catch (error) {
      restProxySyncNext = nowImpl() + 30000;
      restProxySyncError = timedOut(error) ? 'relay_timeout' : String(error?.code || error?.message || 'proxy_sync_failed');
      throw problem(503, restProxySyncError);
    }
  }

  function queueRestProxySync(force = false) {
    if (!syncRestProxies || rest.lastLoadError) return;
    const users = currentRestUsers();
    const signature = signatureOf(users);
    if (restProxySyncing) {
      if (force || signature !== syncingSignature) proxySyncDirty = true;
      return;
    }
    const diskMissing = syncRestProxies === syncMagpieRestProxies &&
      users.some(user => !isolatedProxyUsers.has(normalize(user)));
    if (!force && !diskMissing && signature === lastRestSignature && !restProxySyncError) return;
    if (!force && !diskMissing && nowImpl() < restProxySyncNext) return;
    restProxySyncing = true;
    void enqueueProxySync(async () => {
      try {
        do {
          proxySyncDirty = false;
          syncingSignature = signatureOf(currentRestUsers());
          try {
            await saveProxiesLocked();
          } catch {
            console.error('Magpie rest proxy sync failed', restProxySyncError);
          }
        } while (proxySyncDirty);
      } finally {
        restProxySyncing = false;
      }
    });
  }

  async function commitRemoval(id) {
    try {
      if (!rest.remove(id, { now: nowImpl(), recordCleared: true })) throw problem(503, 'rest_remove_failed');
    } catch (error) {
      // Unlock ran first. Restore the proxy from the rolled-back registry.
      pool.markOff(id);
      await saveProxiesLocked();
      throw error;
    }
    clearFailedMark(id);
    clearAudioVerifyHold(id);
    restIsolationErrors.delete(id);
    restDisableNext.delete(id);
    clearContinuation(id);
  }

  async function tryRefreshAccountQuota(account) {
    try {
      await refreshAccountQuota(account, { configDir, webPort, fetchImpl });
      return true;
    } catch (error) {
      console.error('Magpie account quota refresh failed', account?.user || 'unknown', error?.code || error?.message || error);
      return false;
    }
  }

  async function releaseReturning(candidates) {
    return restTransaction(async () => {
      const ids = new Set(candidates.filter(({ id, record }) =>
        rest.get(id) === record && record.missingSince && lastAccounts.get(id)?.on === true &&
        rest.remaining(id, nowImpl()) === 0).map(item => item.id));
      if (!ids.size) return false;
      try {
        await saveProxiesLocked(ids);
      } catch {
        // The departure marker and local gate stay in place for the next refresh.
        console.error('Magpie rest proxy unlock failed', restProxySyncError);
        return false;
      }
      for (const id of ids) {
        await commitRemoval(id);
        await tryRefreshAccountQuota(lastAccounts.get(id) || candidates.find(item => item.id === id)?.account || { id });
        newlyJoinedIds.add(id);
        persistAutoTestState();
      }
      return true;
    });
  }

  async function applyRest(accounts, scan, beforeDrain, revokedUsers = new Map(), recoveredUsers = new Set()) {
    while (pendingTransaction) await pendingTransaction;
    if (syncRestProxies === syncMagpieRestProxies) {
      const disk = readInitialIsolatedUsers(configDir);
      if (rest.lastLoadError) disk.push(...isolatedProxyUsers);
      setIsolatedUsers(disk);
    }
    lastAccounts = new Map((accounts || []).filter(account => account?.pin).map(account => [idOf(account.pin), account]));
    for (const [oldId, hold] of [...audioVerifyHolds]) {
      const matches = (accounts || []).filter(account => normalize(account?.user) === normalize(hold.user) && account?.pin);
      if (matches.length !== 1) continue;
      const nextId = idOf(matches[0].pin);
      if (nextId === oldId) continue;
      audioVerifyHolds.delete(oldId);
      pool.clearOff(oldId, 'audio_verify');
      const migrated = { ...hold, id: nextId, pin: matches[0].pin, account: matches[0] };
      audioVerifyHolds.set(nextId, migrated);
      pool.markOff(nextId, 'audio_verify');
      if (continuationRounds.has(oldId) && !continuationRounds.has(nextId)) {
        continuationRounds.set(nextId, continuationRounds.get(oldId));
        continuationRounds.delete(oldId);
        saveContinuations();
      }
      const oldTimer = audioVerifyTimers.get(oldId);
      if (oldTimer) {
        clearTimeout(oldTimer);
        audioVerifyTimers.delete(oldId);
        const timer = setTimeout(() => {
          audioVerifyTimers.delete(nextId);
          if (closed || !audioVerifyHolds.has(nextId) || testBusy()) return;
          void startLunaTest(nextId, { audioVerify: true, allowAudioHold: true }).catch(() => fallbackAudioIsolation(nextId));
        }, continuationDelayMs);
        audioVerifyTimers.set(nextId, timer);
        timer.unref?.();
      } else if (!migrated.started) {
        const hasPending = tests.some(t => isPendingJob(t) && t.audioVerify &&
          (t.id === nextId || normalize(t.user) === normalize(migrated.user)));
        if (!hasPending) queueMicrotask(() => startAudioVerification(nextId));
      }
    }
    const enabledCount = [...lastAccounts.values()].filter(a => a?.on === true).length;
    // Reconcile a failed verdict before replacing the pool or draining its queue.
    const identities = restIdentities(accounts);
    if (failedMarks.size) {
      rest.emailCounts = identities.emailCounts;
      migrateFailedMarks(identities);
    }
    for (const [id, failed] of failedMarks) {
      const { test, user, kind = 'luna', diagnosis, at } = failed;
      if (test) {
        if (!rest.get(id) && !isClearedTest(test)) {
          try { markLuna({ ...test, id, user }, Date.parse(test.finishedAt) || nowImpl()); }
          catch { continue; }
        }
      } else if (diagnosis && !rest.get(id)) {
        try { rest.mark(id, user, diagnosis, at || nowImpl(), kind || 'luna'); }
        catch { continue; }
      }
      clearFailedMark(id);
      clearAudioVerifyHold(id);
    }
    const result = rest.enforce(accounts, nowImpl(), {scan, identities, revokedUsers, recoveredUsers});
    for (const id of restIsolationErrors.keys()) {
      if (!rest.records.has(id)) restIsolationErrors.delete(id);
    }
    if (scan) trackNewAccounts(accounts);
    beforeDrain?.(new Set(result.forcedOff.map(item => item.id)));
    for (const item of result.forcedOff) {
      pool.markOff(item.id);
      if (enabledCount <= 1 && isolatedProxyUsers.has(normalize(item.account.user))) {
        restIsolationErrors.delete(item.id);
      } else {
        queueRestDisable(item.account, item.id);
      }
    }
    if (result.expiredReleased.length) {
      const released = await releaseReturning(result.expiredReleased);
      result.changed ||= released;
    } else if (result.changed) {
      try { await restTransaction(async () => { await saveProxiesLocked(); }); }
      catch { console.error('Magpie rest proxy sync failed', restProxySyncError); }
    } else if (rest.records.size || lastRestSignature !== null || restProxySyncError || result.prunedMissing.length) {
      queueRestProxySync(result.changed);
    }
    return result;
  }
  function trackNewAccounts(accounts) {
    const currentIds = new Set();
    let changed = false;
    for (const account of accounts || []) {
      if (account?.provider !== 'codex' || account?.kind !== 'account' || !account.pin) continue;
      const id = idOf(account.pin);
      currentIds.add(id);
      if (hasSyncedOnce && !knownAccountIds.has(id) && !rest.get(id)) {
        if (!newlyJoinedIds.has(id)) {
          newlyJoinedIds.add(id);
          changed = true;
        }
      }
      if (!knownAccountIds.has(id)) {
        knownAccountIds.add(id);
        changed = true;
      }
    }
    if (hasSyncedOnce || currentIds.size > 0) {
      for (const id of [...knownAccountIds]) {
        if (!currentIds.has(id)) {
          knownAccountIds.delete(id);
          changed = true;
        }
      }
    }
    hasSyncedOnce = true;
    for (const id of [...newlyJoinedIds]) {
      if (!currentIds.has(id)) {
        newlyJoinedIds.delete(id);
        changed = true;
      }
    }
    if (changed) persistAutoTestState();
  }
  function triggerImmediateNewAccountTest() {
    if (!autoTestEnabled || !newlyJoinedIds.size || testBusy()) return;
    const hasEligibleNew = [...newlyJoinedIds].some(id => isAutoTestEligible(pool.entries.get(id)));
    if (hasEligibleNew) {
      queueMicrotask(() => { maybeRunAutoLunaTest(); });
    }
  }
  // Both refresh paths observe the same upstream account list.
  function hasAccountHistory() {
    return knownAccountIds.size || rest.records.size || failedMarks.size || pool.reservations.size || tests.some(isPendingJob);
  }
  function transientEmpty(accounts) {
    if (accounts.length || !hasAccountHistory()) {
      emptyAccountReads = 0;
      return false;
    }
    return ++emptyAccountReads < 2;
  }
  function countQuotaErrors(quotas) {
    const active = new Set([...lastAccounts.values()].filter(a => a.on === true).map(a => normalize(a.user)));
    const blocked = new Set([...isolatedProxyUsers, ...currentRestUsers().map(normalize)]);
    let quotaErrors = 0;
    let restBlockedQuotaCount = 0;
    for (const [user, card] of quotas) {
      if (!card.error && !card.readError) continue;
      if (blocked.has(user) || rest.isPendingRelogin(user)) restBlockedQuotaCount++;
      else if (active.has(user)) quotaErrors++;
    }
    return { quotaErrors, restBlockedQuotaCount, restTotalCount: rest.records.size };
  }
  function sync(observedAccounts) {
    if (closed || refreshing) return refreshing;
    pruneContinuations(nowImpl());
    const snapshotSeq = ++pool.syncSeq;
    refreshing = Promise.all([observedAccounts ?? metadata('accounts?provider=codex&models=1'), metadata('quotas/cards')])
      .then(async ([accounts,cards]) => {
        if (transientEmpty(accounts)) return;
        const quotas = deduplicateCodexCards(cards);
        const revokedUsers = new Map();
        const recoveredUsers = new Set();
        for (const account of accounts || []) {
          if (account?.lapsed === true && account.user) revokedUsers.set(normalize(account.user), 'account_lapsed');
        }
        for (const [user, card] of quotas) {
          const reason = isLoginRevokedSignal(card?.error) ? card.error : isLoginRevokedSignal(card?.readError) ? card.readError : '';
          if (reason) revokedUsers.set(user, reason);
        }
        for (const account of accounts || []) {
          if (account?.provider !== 'codex' || account?.kind !== 'account' || !account.user || account.lapsed === true) continue;
          const userKey = normalize(account.user);
          if (revokedUsers.has(userKey)) continue;
          const card = quotas.get(userKey);
          if (card && !card.error && !card.readError && Array.isArray(card.windows) && card.windows.length > 0) {
            recoveredUsers.add(userKey);
          }
        }
        await applyRest(accounts, true, blocked => pool.replace(accounts, quotas, blocked, snapshotSeq), revokedUsers, recoveredUsers);
        let revoked = false;
        for (const test of tests) {
          if (isPendingJob(test) && pool.reservations.get(test.id) !== test) {
            Object.assign(test, { state: 'failed', error: 'account_revoked', finishedAt: new Date(nowImpl()).toISOString() });
            revoked = true;
          }
        }
        if (revoked || (testsPersistError && !testDispatchLock)) saveTests();
        if (continuationError && !continuationLoadError) saveContinuations();
        quotaStats = countQuotaErrors(quotas);
        triggerImmediateNewAccountTest();
      }).catch(() => {
        quotaStats = { quotaErrors: null, restBlockedQuotaCount: 0, restTotalCount: rest.records.size };
        pool.markSyncFailed();
      }).finally(() => { refreshing = undefined; });
    return refreshing;
  }
  async function enforceRest() {
    if (closed || restChecking || refreshing) return;
    restChecking = true;
    try {
      const accounts = await metadata('accounts?provider=codex&models=1');
      if (refreshing) return;
      // Use this exact observation for the full refresh, without counting it twice.
      if (!accounts.length && hasAccountHistory()) return await sync(accounts);
      emptyAccountReads = 0;
      const result = await applyRest(accounts, false);
      if (result.changed) await sync();
    } catch {
    } finally {
      restChecking = false;
    }
  }
  function resolveAccountId(id) {
    if (id.length === 12) return id;
    const ids = new Set([...lastAccounts.keys(), ...pool.entries.keys(), ...rest.records.keys()]);
    const matches = [...ids].filter(key => key.startsWith(id));
    if (matches.length > 1) throw problem(409, 'ambiguous_account_id');
    return matches[0] ?? id;
  }
  function findTestAccount(id) {
    const key = resolveAccountId(id);
    const account = lastAccounts.get(key);
    if (account) return {id: key, account};
    const entry = pool.entries.get(key);
    return entry ? {id: key, account: {id: key, user: entry.user, pin: entry.pin, on: entry.enabled}} : null;
  }
  async function getFingerprintToken(force = false) {
    if (fingerprintToken && !force) return fingerprintToken;
    const response = await fetch('http://127.0.0.1:' + fingerprintPort + '/', {signal: internalSignal(4000)});
    if (!response.ok) throw problem(503, 'fingerprint_unavailable');
    const html = await response.text();
    const match = html.match(/window\.__FINGERPRINT__=(\{.*?\})<\/script>/s);
    if (!match) throw problem(503, 'fingerprint_unavailable');
    const token = JSON.parse(match[1]).token;
    if (!token) throw problem(503, 'fingerprint_unavailable');
    fingerprintToken = token;
    return token;
  }
  async function fingerprintApi(path, {method = 'GET', body, retried = false, beforeSend, onRejected} = {}) {
    lifetime.signal.throwIfAborted();
    const token = await getFingerprintToken();
    lifetime.signal.throwIfAborted();
    beforeSend?.();
    const response = await fetch('http://127.0.0.1:' + fingerprintPort + '/api/' + path, {
      method,
      redirect: 'error',
      headers: {authorization: 'Bearer ' + token, ...(body ? {'content-type': 'application/json'} : {})},
      body: body ? JSON.stringify(body) : undefined,
      signal: internalSignal(10000)
    });
    if (!response.ok) {
      onRejected?.();
      if (response.status === 401 && !retried) {
        fingerprintToken = '';
        return fingerprintApi(path, {method, body, retried: true, beforeSend, onRejected});
      }
      if (response.status === 400 && method === 'POST') throw problem(503, 'fingerprint_job_failed');
      if (response.status === 409) throw problem(409, 'fingerprint_busy');
      if (response.status === 404) throw problem(404, 'fingerprint_job_missing');
      if (response.status === 503) throw problem(503, 'fingerprint_unavailable');
      throw problem(503, 'fingerprint_request_failed');
    }
    return response.json();
  }
  // Reserve durably before POST. A crash before the job ID is known keeps the
  // account busy until the same deadline as a queued job, without replaying POST.
  function stageTests() {
    if (pending.error) {
      testsPersistError = pending.error;
      throw problem(503, 'tests_persist_failed');
    }
    try {
      const snapshot = dispatchingTest ? [dispatchingTest, ...tests] : tests;
      writeJsonAtomic(pendingFile, { version: 1, tests: snapshot });
    } catch (error) {
      testsPersistError = 'tests_persist_failed:' + (error.code || 'write');
      throw problem(503, 'tests_persist_failed');
    }
  }
  function saveTests() {
    tests = tests.filter((test, i) => i < 200 || isPendingJob(test) || test.isolationPending);
    try {
      stageTests();
      // Never replace damaged history. Retry once the blocked path is removed.
      if (history.error) {
        const recovered = loadState(testsFile, 'tests', validTests);
        if (recovered.error || recovered.value) return;
        history.error = '';
      }
      if (dispatchingTest) return;
      renameSync(pendingFile, testsFile);
      testsPersistError = '';
    } catch (error) {
      if (error.code !== 'tests_persist_failed') testsPersistError = 'tests_persist_failed:' + (error.code || 'publish');
      console.error('Could not save fingerprint tests', testsPersistError);
    }
  }
  function saveContinuations() {
    if (continuationLoadError) return;
    try {
      writeJsonAtomic(continuationFile, { version: 1, rounds: Object.fromEntries(continuationRounds) });
      continuationError = '';
    } catch (error) {
      continuationError = String(error?.code || 'continuation_persist_failed');
      console.error('Could not save continuations', continuationError);
    }
  }
  function clearContinuation(id) {
    if (continuationRounds.delete(id)) saveContinuations();
  }
  function pruneContinuations(now) {
    let changed = false;
    for (const [id, round] of continuationRounds) {
      if (failedMarks.has(id) || now - round.lastAt <= roundTimeoutMs) continue;
      continuationRounds.delete(id);
      changed = true;
    }
    if (changed) saveContinuations();
  }
  function loadContinuations() {
    try {
      const data = JSON.parse(readFileSync(continuationFile, 'utf8'));
      if (data?.version !== 1 || !data.rounds) return;
      for (const [id, round] of Object.entries(data.rounds)) {
        if (!Number.isFinite(round?.lastAt) || !Number.isFinite(round.nextAt) ||
            !Array.isArray(round.runs) || ![1, 2].includes(round.runs.length)) continue;
        const seen = new Set();
        round.runs = round.runs.filter(run => {
          if (!run?.jobId) return true;
          if (seen.has(run.jobId)) return false;
          seen.add(run.jobId);
          completedJobs.add(run.jobId);
          return true;
        });
        continuationRounds.set(id, round);
      }
      pruneContinuations(nowImpl());
    } catch (error) {
      if (error?.code === 'ENOENT') return;
      continuationLoadError = String(error?.code || 'continuation_load_failed');
      console.error('Could not load continuations', continuationLoadError);
    }
  }
  function recoverPendingContinuations(now = nowImpl()) {
    const latestById = new Map();
    for (const test of tests) {
      if (!latestById.has(test.id)) latestById.set(test.id, test);
    }
    let recovered = false;
    for (const [id, latest] of latestById) {
      if (isPendingJob(latest) || !latest.continuation?.pending) continue;
      if (continuationRounds.has(id) || rest.get(id) || isClearedTest(latest)) continue;
      const lastAt = Date.parse(latest.finishedAt || latest.startedAt) || 0;
      if (!lastAt || now - lastAt > roundTimeoutMs) continue;
      const maxRuns = Math.min(2, Math.max(1, Number(latest.continuation.attempt) || 1));
      const matched = [];
      for (const item of tests) {
        if (item.id !== id || isPendingJob(item) || isClearedTest(item)) continue;
        const itemAt = Date.parse(item.finishedAt || item.startedAt) || 0;
        if (!itemAt || lastAt - itemAt > roundTimeoutMs) break;
        matched.push(item);
        if (matched.length >= maxRuns) break;
      }
      if (!matched.length) matched.push(latest);
      matched.reverse();
      const runs = matched.map(item => ({
        state: item.state,
        prediction: item.prediction,
        usedOutputs: item.usedOutputs,
        truncatedSamples: item.truncatedSamples,
        jobId: item.jobId
      }));
      if (!runs.some(run => run.jobId === latest.jobId)) {
        runs[runs.length - 1] = {
          state: latest.state,
          prediction: latest.prediction,
          usedOutputs: latest.usedOutputs,
          truncatedSamples: latest.truncatedSamples,
          jobId: latest.jobId
        };
      }
      const startedAt = Date.parse(matched[0].startedAt || latest.startedAt) || lastAt;
      continuationRounds.set(id, { startedAt, lastAt, nextAt: lastAt + continuationDelayMs, runs });
      recovered = true;
      if (latest.audioVerify) {
        audioVerifyHolds.set(id, { id, user: latest.user, pin: null, account: { id, user: latest.user }, started: true });
        pool.markOff(id, 'audio_verify');
        const timer = setTimeout(() => {
          audioVerifyTimers.delete(id);
          if (closed || !audioVerifyHolds.has(id) || testBusy()) return;
          void startLunaTest(id, { audioVerify: true, allowAudioHold: true }).catch(() => fallbackAudioIsolation(id));
        }, Math.max(0, lastAt + continuationDelayMs - now));
        audioVerifyTimers.set(id, timer);
        timer.unref?.();
      } else if (autoTestEnabled) {
        scheduleContinuation();
      }
    }
    if (recovered && !continuationLoadError) saveContinuations();
  }
  function summarizeTest(job, test) {
    const results = Array.isArray(job?.results) ? job.results : [];
    const user = normalize(test.user);
    const email = emailKeyOf(user);
    const targets = row => [row?.target?.account, row?.target?.accountName].map(normalize).filter(Boolean);
    let result = results.find(row => targets(row).includes(user));
    // A bare email can identify a decorated user only when it resolves to one workspace.
    if (!result && email && !(rest.emailCounts.get(email) > 1)) {
      const matches = results.filter(row => targets(row).some(value =>
        (value === email || user === email) && emailKeyOf(value) === email));
      if (matches.length === 1) result = matches[0];
    }
    if (!result) {
      return { state: 'failed', prediction: null, usedOutputs: 0, error: 'target_account_mismatch',
        finishedAt: job?.finishedAt || null };
    }
    if (result.target?.model !== undefined && !['codex/gpt-6.3-astra', 'gpt-6.3-astra'].includes(result.target.model)) {
      return { state: 'failed', prediction: null, usedOutputs: 0, error: 'target_model_mismatch',
        finishedAt: job?.finishedAt || null };
    }
    const analysis = result?.analysis || {};
    const samples = Array.isArray(result?.samples) ? result.samples : [];
    const resultsList = Array.isArray(analysis.results) ? analysis.results : [];
    const astraEntry = resultsList.find(item => item?.model === 'gpt-6.3-astra');
    return {
      state: result.state && result.state !== 'completed' ? 'failed' : job.state,
      decision: analysis.decision ?? null,
      prediction: analysis.prediction ?? null,
      probability: analysis.probability ?? null,
      rankingScore: Number.isFinite(analysis.ranking_score) ? analysis.ranking_score : null,
      astraScore: Number.isFinite(astraEntry?.score) ? astraEntry.score : null,
      usedOutputs: analysis.used_outputs ?? null,
      totalSamples: samples.length || null,
      truncatedSamples: samples.filter(sample => sample?.state === 'truncated').length,
      finishedAt: job?.finishedAt || null,
      error: result?.error || job?.error || null
    };
  }
  function testTargetError(id, user, owner) {
    const entry = pool.entries.get(id);
    const raw = lastAccounts.get(id);
    if (closed || !entry || entry.id !== id || !raw || !user || user !== normalize(raw.user) ||
        user !== normalize(entry.user) || raw.pin !== entry.pin) return 'account_not_available';
    if (isolatedProxyUsers.has(user)) return 'rest_proxy_isolated';
    if (pendingMarks.has(id) || rest.get(id) || rest.hasUser(user)) return 'rest_not_ready';
    if (audioVerifyHolds.has(id) && !owner?.audioVerify) return 'audio_verify_hold';
    if (pool.metrics.get(id)?.active || (pool.reservations.has(id) && pool.reservations.get(id) !== owner)) return 'account_busy';
    if (!pool.supportsModel(entry, 'codex/gpt-6.3-astra')) return 'model_not_supported';
    if ((!entry.enabled && !owner?.audioVerify) || raw.on !== true || !pool.healthy() ||
        pool.state(entry, undefined, owner) !== 'ready') return 'account_not_available';
    return '';
  }
  function isAutoTestEligible(entry, owner) {
    return Boolean(entry && !testTargetError(entry.id, normalize(entry.user), owner));
  }
  function pickAutoLunaCandidate(now = nowImpl()) {
    if (closed || !autoTestEnabled || !pool.healthy() || evaluating() || lastAccounts.size === 0) return null;
    if (testBusy()) return null;
    const eligible = [];
    for (const entry of pool.entries.values()) {
      if (!isAutoTestEligible(entry)) continue;
      const last = tests.find(t => t.id === entry.id || normalize(t.user) === normalize(entry.user));
      const lastAt = Date.parse(last?.finishedAt || last?.startedAt) || 0;
      // A failed POST takes precedence over both new-account and continuation priority.
      if (last?.creationFailed && now - lastAt < autoTestFailCooldownMs) continue;
      const round = continuationRounds.get(entry.id);
      if (round && now - round.lastAt <= roundTimeoutMs) {
        if (now >= (round.nextAt || 0)) {
          eligible.push({ entry, lastAt: round.lastAt || 0, priority: -2 });
        }
        continue;
      }
      if (newlyJoinedIds.has(entry.id)) {
        eligible.push({ entry, lastAt: 0, priority: -1 });
        continue;
      }
      if (!last) {
        eligible.push({ entry, lastAt: 0, priority: 0 });
        continue;
      }
      const cooldown = last.state === 'completed' ? autoTestIntervalMs : autoTestFailCooldownMs;
      if (now - lastAt >= cooldown) {
        eligible.push({ entry, lastAt, priority: 2 });
      }
    }
    if (!eligible.length) return null;
    eligible.sort((a, b) => a.priority - b.priority || a.lastAt - b.lastAt);
    return eligible[0].entry;
  }
  async function startLunaTest(id, { auto = false, audioVerify = false, allowAudioHold = false } = {}) {
    if (evaluating()) throw problem(409, 'evaluation_running');
    if (testBusy()) throw problem(409, 'test_running');
    testDispatchLock = true;
    try {
      const found = findTestAccount(id);
      if (!found) throw problem(409, 'account_not_found');
      const { account } = found;
      const user = normalize(account.user);
      function checkTarget() {
        const error = testTargetError(found.id, user, test);
        if (auto && (error || !autoTestEnabled || evaluating())) throw problem(409, 'auto_test_ineligible');
        if (error) throw problem(409, error);
        if (pool.reservations.get(found.id) !== test) throw problem(409, 'account_busy');
      }
      const payload = {
        targets: [{model: 'codex/gpt-6.3-astra', account: account.user, accountName: account.user}],
        api: 'auto', effort: 'low', serviceTier: 'default', strict: false,
        targetParallel: 1, sampleParallel: 3, deadlineSeconds: 600
      };
      const test = {
        id: found.id, user: account.user, email: emailOf(account.user), jobId: null,
        state: 'running', auto, startedAt: new Date(nowImpl()).toISOString(), finishedAt: null,
        decision: null, prediction: null, probability: null, rankingScore: null, astraScore: null,
        usedOutputs: null, totalSamples: null, truncatedSamples: 0, error: null,
        audioVerify: Boolean(audioVerify)
      };
      const error = testTargetError(found.id, user, allowAudioHold ? { audioVerify: true } : undefined);
      if (error) throw problem(409, auto ? 'auto_test_ineligible' : error);
      if (!pool.reserve(test)) throw problem(409, 'account_busy');
      let unconfirmed = false;
      try {
        checkTarget();
        if (auto && startTestImpl) {
          const started = await startTestImpl(found.id, { auto });
          if (started && isPendingJob(started) && pool.reservations.get(found.id) === test) {
            pool.reservations.set(found.id, started);
          } else pool.unreserve(test);
          if (started && !tests.includes(started)) {
            tests.unshift(started);
            saveTests();
          }
          if (newlyJoinedIds.delete(found.id)) persistAutoTestState();
          return started;
        }
        const job = await fingerprintApi('jobs', {
          method: 'POST', body: payload,
          beforeSend() {
            checkTarget();
            dispatchingTest = test;
            stageTests();
            unconfirmed = true;
          },
          onRejected() { unconfirmed = false; }
        });
        if (!job?.id) throw problem(503, 'fingerprint_job_failed');
        if (pool.reservations.get(found.id) !== test) throw problem(409, 'account_revoked');
        test.jobId = job.id;
        dispatchingTest = undefined;
      } catch (error) {
        const staged = dispatchingTest === test;
        dispatchingTest = undefined;
        if (unconfirmed && pool.reservations.get(found.id) === test) {
          // Keep the pre-POST snapshot and its original deadline until polling expires it.
          test.error = 'fingerprint_job_unconfirmed';
          tests.unshift(test);
          if (newlyJoinedIds.delete(found.id)) persistAutoTestState();
          if (timedOut(error)) throw problem(504, 'relay_timeout');
          throw error;
        }
        pool.unreserve(test);
        if (!closed && auto && error?.code !== 'auto_test_ineligible') {
          tests.unshift({ ...test, state: 'failed', creationFailed: true, finishedAt: new Date(nowImpl()).toISOString(),
            error: String(error?.code || error?.message || 'fingerprint_job_failed') });
          if (newlyJoinedIds.delete(found.id)) persistAutoTestState();
          saveTests();
        } else if (staged && !closed && error.code !== 'tests_persist_failed') saveTests();
        if (timedOut(error)) throw problem(504, 'relay_timeout');
        throw error;
      }
      tests.unshift(test);
      if (newlyJoinedIds.delete(found.id)) persistAutoTestState();
      saveTests();
      return test;
    } finally {
      testDispatchLock = false;
    }
  }
  async function maybeRunAutoLunaTest(now = nowImpl()) {
    const candidate = pickAutoLunaCandidate(now);
    if (!candidate) return null;
    autoTestLastRunAt = now;
    autoTestLastTarget = { id: candidate.id.slice(0, 6), email: candidate.email };
    try {
      const started = await startLunaTest(candidate.id, { auto: true });
      autoTestLastError = '';
      return started;
    } catch (error) {
      autoTestLastError = String(error?.code || error?.message || 'auto_test_failed');
      return null;
    }
  }
  function scheduleContinuation() {
    clearTimeout(continuationTimer);
    // Even a zero delay must run after the poller's finally releases the reservation.
    continuationTimer = setTimeout(() => { maybeRunAutoLunaTest(); }, continuationDelayMs);
    continuationTimer.unref?.();
  }
  function isClearedTest(test) {
    return rest.isClearedDiagnosis(test.user, { job: test.jobId, createdAt: test.startedAt });
  }
  function clearAudioVerifyHold(id) {
    const timer = audioVerifyTimers.get(id);
    if (timer) {
      clearTimeout(timer);
      audioVerifyTimers.delete(id);
    }
    if (!audioVerifyHolds.delete(id)) return;
    const entry = pool.entries.get(id);
    if (entry?.reason === 'audio_verify') pool.clearOff(id, 'audio_verify');
  }

  function fallbackAudioIsolation(id, fallback = {}) {
    const hold = audioVerifyHolds.get(id);
    if (!hold) return;
    const at = nowImpl();
    const diagnosis = {
      prediction: 'gpt-5.6-luna',
      usedOutputs: fallback.usedOutputs ?? null,
      probability: fallback.probability ?? null,
      job: fallback.job || 'audio-unsupported',
      reason: 'audio-unsupported'
    };
    beginIsolation(id);
    const work = restTransaction(async () => {
      clearContinuation(id);
      rest.mark(id, hold.user, diagnosis, at, 'luna');
      pool.markOff(id);
      await saveProxiesLocked();
      const enabledCount = [...lastAccounts.values()].filter(a => a?.on === true).length;
      if (!(enabledCount <= 1 && hold.account?.on === true && isolatedProxyUsers.has(normalize(hold.user)))) {
        queueRestDisable(hold.account || { id, user: hold.user, pin: hold.pin }, id);
      }
    }).then(() => {
      clearAudioVerifyHold(id);
      finishMark(id);
      void sync();
    }).catch(error => {
      holdFailedMark(id, hold.user, undefined, 'luna', diagnosis, at);
      pool.markOff(id);
      console.error('Could not persist audio isolation', error?.code || 'rest_persist_failed');
    });
    return work;
  }

  function startAudioVerification(id) {
    const hold = audioVerifyHolds.get(id);
    if (!hold || closed) return;
    hold.started = true;
    if (testBusy()) return void fallbackAudioIsolation(id);
    void startLunaTest(id, { audioVerify: true, allowAudioHold: true }).catch(() => fallbackAudioIsolation(id));
  }

  function isolateAudioUnsupported(lease) {
    audioRejects++;
    const identity = currentAccountIdentity(lease.id, lease.user || pool.entries.get(lease.id)?.user,
      { id: lease.id, user: lease.user || pool.entries.get(lease.id)?.user, pin: lease.pin });
    const id = identity.id;
    const account = identity.account || { id, user: identity.user, pin: lease.pin };
    if (!account?.user) return;
    audioVerifyHolds.set(id, { id, user: account.user, pin: account.pin || lease.pin, account, started: false });
    pool.markOff(id, 'audio_verify');
    queueMicrotask(() => startAudioVerification(id));
  }

  function isolateRevoked(lease, result) {
    const identity = currentAccountIdentity(lease.id, lease.user || pool.entries.get(lease.id)?.user,
      { id: lease.id, user: lease.user || pool.entries.get(lease.id)?.user, pin: lease.pin });
    const id = identity.id;
    const account = identity.account || { id, user: identity.user, pin: lease.pin };
    if (!account?.user) return;
    const at = nowImpl();
    const diagnosis = {
      prediction: 'login-revoked', usedOutputs: null, probability: null,
      job: 'upstream-401', reason: result?.error || 'upstream_401_login_revoked'
    };
    beginIsolation(id);
    pool.markOff(id, 'revoked');
    void restTransaction(async () => {
      rest.mark(id, account.user, diagnosis, at, 'revoked');
      pool.markOff(id);
      await saveProxiesLocked();
      const enabledCount = [...lastAccounts.values()].filter(a => a?.on === true).length;
      if (!(enabledCount <= 1 && account.on === true && isolatedProxyUsers.has(normalize(account.user)))) {
        queueRestDisable(account, id);
      }
    }).then(() => { finishMark(id); void sync(); }).catch(error => {
      holdFailedMark(id, account.user, undefined, 'revoked', diagnosis, at);
      pool.markOff(id);
      console.error('Could not persist revoked-login isolation', error?.code || 'rest_persist_failed');
    });
  }
  function markLuna(test, now) {
    rest.mark(test.id, test.user, {
      prediction: test.roundVerdict.winner, usedOutputs: test.usedOutputs, probability: null, job: test.jobId
    }, now);
  }
  async function isolateAsLuna(test, now) {
    beginIsolation(test.id);
    try {
      markLuna(test, now);
    } catch (error) {
      test.isolationPending = true;
      holdFailedMark(test.id, test.user, test);
      throw error;
    }
    finishMark(test.id);
    const account = lastAccounts.get(test.id) || {id: test.id, user: test.user};
    const enabledCount = [...lastAccounts.values()].filter(a => a?.on === true).length;
    if (!(enabledCount <= 1 && account?.on === true && isolatedProxyUsers.has(String(account.user || '').trim().toLowerCase()))) {
      queueRestDisable(account, test.id);
    }
    queueRestProxySync(true);
    await sync();
  }
  async function handleCompletedTest(test, now = nowImpl()) {
    while (pendingTransaction) await pendingTransaction;
    if (isClearedTest(test)) return;
    if (test.jobId) {
      if (completedJobs.has(test.jobId) || rest.get(test.id)?.job === test.jobId ||
          continuationRounds.get(test.id)?.runs.some(run => run.jobId === test.jobId)) return;
      completedJobs.add(test.jobId);
      if (completedJobs.size > 400) completedJobs.delete(completedJobs.values().next().value);
    }
    if (test.audioVerify) {
      let hold = audioVerifyHolds.get(test.id);
      if (!hold) {
        if (rest.get(test.id) || isClearedTest(test)) return;
        const account = lastAccounts.get(test.id) || { id: test.id, user: test.user };
        hold = { id: test.id, user: account.user || test.user, pin: account.pin || null, account, started: true };
        audioVerifyHolds.set(test.id, hold);
        pool.markOff(test.id, 'audio_verify');
      }
      if (test.state !== 'completed') {
        fallbackAudioIsolation(test.id, { job: test.jobId, usedOutputs: test.usedOutputs, probability: test.probability });
        return;
      }
      if (hasFullSamples(test) && topModelOf(test)) {
        const top = topModelOf(test);
        test.roundVerdict = { decided: true, winner: top, counts: { [top]: 1 }, validRuns: 1, isLuna: top === 'gpt-5.6-luna' };
        test.continuation = null;
        if (test.roundVerdict.isLuna) {
          await isolateAsLuna(test, now);
          clearAudioVerifyHold(test.id);
        } else if (top === 'gpt-6.3-astra') {
          clearContinuation(test.id);
          clearAudioVerifyHold(test.id);
        } else {
          fallbackAudioIsolation(test.id, { job: test.jobId, usedOutputs: test.usedOutputs, probability: test.probability });
        }
        return;
      }
      let round = continuationRounds.get(test.id);
      if (!round || now - round.lastAt > roundTimeoutMs) {
        round = { startedAt: now, lastAt: now, nextAt: now, runs: [] };
        continuationRounds.set(test.id, round);
      }
      round.runs.push({ state: test.state, prediction: test.prediction, usedOutputs: test.usedOutputs,
        truncatedSamples: test.truncatedSamples, jobId: test.jobId });
      round.lastAt = now;
      round.nextAt = now + continuationDelayMs;
      if (round.runs.length < 3) {
        saveContinuations();
        test.continuation = { attempt: round.runs.length, maxAttempts: 3, pending: true };
        test.roundVerdict = null;
        const nextId = test.id;
        const timer = setTimeout(() => {
          audioVerifyTimers.delete(nextId);
          if (closed || !audioVerifyHolds.has(nextId) || testBusy()) return;
          void startLunaTest(nextId, { audioVerify: true, allowAudioHold: true }).catch(() => fallbackAudioIsolation(nextId));
        }, continuationDelayMs);
        audioVerifyTimers.set(nextId, timer);
        timer.unref?.();
        return;
      }
      const verdict = decideRoundTopModel(round.runs);
      test.continuation = { attempt: round.runs.length, maxAttempts: 3, pending: false };
      test.roundVerdict = verdict;
      if (verdict.isLuna) {
        await isolateAsLuna(test, now);
        clearAudioVerifyHold(test.id);
      } else if (verdict.winner === 'gpt-6.3-astra') {
        clearContinuation(test.id);
        clearAudioVerifyHold(test.id);
      } else {
        fallbackAudioIsolation(test.id, { job: test.jobId, usedOutputs: test.usedOutputs, probability: test.probability });
      }
      return;
    }
    // 1. 3/3 full samples -> decide immediately by top model only (ignore score/probability)
    if (hasFullSamples(test) && topModelOf(test)) {
      const top = topModelOf(test);
      test.roundVerdict = { decided: Boolean(top), winner: top, counts: top ? { [top]: 1 } : {}, validRuns: top ? 1 : 0, isLuna: top === 'gpt-5.6-luna' };
      test.continuation = null;
      if (test.roundVerdict.isLuna) await isolateAsLuna(test, now);
      clearContinuation(test.id);
      return;
    }
    // 2. Partial/failed samples -> continue up to 3 attempts, then pick majority top model (no score/AND gate)
    let round = continuationRounds.get(test.id);
    if (!round || now - round.lastAt > roundTimeoutMs) {
      round = { startedAt: now, lastAt: now, nextAt: now, runs: [] };
      continuationRounds.set(test.id, round);
    }
    round.runs.push({
      state: test.state,
      prediction: test.prediction,
      usedOutputs: test.usedOutputs,
      truncatedSamples: test.truncatedSamples,
      jobId: test.jobId
    });
    round.lastAt = now;
    round.nextAt = now + continuationDelayMs;
    if (round.runs.length < 3) {
      saveContinuations();
      const pending = autoTestEnabled && isAutoTestEligible(pool.entries.get(test.id), test);
      test.continuation = { attempt: round.runs.length, maxAttempts: 3, pending };
      test.roundVerdict = null;
      if (pending) scheduleContinuation();
      return;
    }
    const verdict = decideRoundTopModel(round.runs);
    test.continuation = { attempt: round.runs.length, maxAttempts: 3, pending: false };
    test.roundVerdict = verdict;
    if (verdict.isLuna) await isolateAsLuna(test, now);
    clearContinuation(test.id);
  }
  async function pollLunaTests() {
    if (closed || testPolling) return;
    if (testsPersistError && !testDispatchLock) saveTests();
    if (continuationError && !continuationLoadError) saveContinuations();
    const running = tests.filter(isPendingJob);
    if (!running.length) return;
    testPolling = true;
    let changed = false;
    try {
      for (const test of running) {
        let job;
        try {
          if (test.jobId) job = await fingerprintApi('jobs/' + encodeURIComponent(test.jobId));
        } catch {
          // Transient failures and missing jobs share the same local deadline.
        }
        if (closed || !isPendingJob(test)) continue;
        const now = nowImpl();
        if (!job?.state || isPendingJob(job)) {
          if (now - Date.parse(test.startedAt) <= jobTimeoutMs) continue;
          Object.assign(test, { state: 'failed', error: 'fingerprint_job_timeout',
            prediction: null, usedOutputs: 0, finishedAt: new Date(now).toISOString() });
        } else {
          Object.assign(test, summarizeTest(job, test));
          test.finishedAt ||= new Date(now).toISOString();
        }
        changed = true;
        try {
          await handleCompletedTest(test, now);
        } catch (error) {
          test.error = error?.code || 'fingerprint_result_failed';
        } finally {
          pool.unreserve(test);
        }
      }
    } finally {
      if (changed) saveTests();
      testPolling = false;
      triggerImmediateNewAccountTest();
    }
  }
  async function handle(req,res) {
    const authority = req.headers.host;
    const local = req.socket.localPort;
    if (!['127.0.0.1:'+local,'localhost:'+local].includes(authority) ||
        (req.headers.origin && req.headers.origin !== 'http://'+authority) ||
        req.headers['sec-fetch-site'] === 'cross-site') throw problem(403,'local_only');
    const route = req.url.split('?')[0];
    if (req.method === 'POST' && (route.startsWith('/rest/') || route.startsWith('/test/'))) {
      // Reserve the entire decoded allowance, including chunked and compressed bodies.
      if (adminBytes + adminBodyLimit > adminBudget || inflight >= 48) throw problem(503, 'relay_full', 5);
      adminBytes += adminBodyLimit;
      inflight++;
      try { return await dispatch(req, res, route); }
      finally { adminBytes -= adminBodyLimit; inflight--; }
    }
    return dispatch(req, res, route);
  }

  async function dispatch(req, res, route) {
    if (route==='/evaluation' && req.method==='POST') {
      if (req.headers.origin!=='http://'+req.headers.host || req.headers['x-confirm-evaluation']!=='run-six' ||
          req.headers['sec-fetch-site']!=='same-origin') throw problem(403,'local_confirmation_required');
      req.resume();
      if (evaluating()) throw problem(409,'evaluation_running');
      if (testBusy()) throw problem(409,'test_running');
      if (!pool.healthy() || pool.delay('all')) throw problem(503,'pool_not_ready');
      evaluationError='';
      evaluation=startSuite('relay','high',undefined,reportRoot).catch(()=>{ evaluationError='evaluation_failed'; })
        .finally(()=>{evaluation=undefined;});
      json(res,202,{accepted:true});
      return;
    }
    if (route==='/evaluation' && req.method==='GET') {
      json(res,200,{...reports(reportRoot),running:evaluating(),error:evaluationError});
      return;
    }
    if (route==='/rest/mark' && req.method==='POST') {
      if (req.headers['x-confirm-rest']!=='1') throw problem(403,'confirmation_required');
      const payload = await getBody(req, { maxBytes: adminBodyLimit });
      const id = String(payload.data?.id || '');
      if (!/^[a-f0-9]{6,12}$/.test(id)) throw problem(400,'invalid_account_id');
      const found = findTestAccount(id);
      if (!found) throw problem(404,'account_not_found');
      const account = found.account;
      if (!account?.user) throw problem(400,'missing_account_user');
      const userLower = normalize(account.user);
      // Also block selection while an earlier proxy write holds the chain.
      pendingMarks.set(found.id, (pendingMarks.get(found.id) || 0) + 1);
      let alreadyMarked = false;
      try {
        await restTransaction(async () => {
          const existing = rest.get(found.id);
          if (existing && (existing.kind || 'luna') === 'luna' && normalize(existing.user) === userLower &&
              !rest.lastPersistError && !failedMarks.has(found.id) && isolatedProxyUsers.has(userLower)) {
            alreadyMarked = true;
            return;
          }
          const latestTest = tests.find(t => t.id === found.id || normalize(t.user) === userLower);
          const previous = rest.snapshot();
          const entry = pool.entries.get(found.id);
          const prevPool = entry && { enabled: entry.enabled, reason: entry.reason };
          rest.mark(found.id, account.user, {
            prediction: latestTest?.prediction || 'gpt-5.6-luna',
            usedOutputs: latestTest?.usedOutputs ?? null,
            probability: latestTest?.probability ?? null,
            job: latestTest?.jobId || 'manual'
          }, nowImpl());
          pool.markOff(found.id);
          try {
            await saveProxiesLocked();
          } catch (error) {
            const marked = rest.snapshot();
            Object.assign(rest, previous);
            rest.commit(marked);
            if (entry) Object.assign(entry, prevPool);
            throw error;
          }
          clearFailedMark(found.id);
          const enabledCount = [...lastAccounts.values()].filter(a => a?.on === true).length;
          if (!(enabledCount <= 1 && account.on === true && isolatedProxyUsers.has(userLower))) {
            queueRestDisable(account, found.id);
          }
        });
      } finally {
        finishMark(found.id);
      }
      await sync();
      json(res,200,{marked:true,alreadyMarked,id:found.id,isolated:isolatedProxyUsers.has(userLower)});
      return;
    }
    if (route==='/test/auto' && req.method==='POST') {
      if (req.headers['x-confirm-test']!=='1') throw problem(403,'confirmation_required');
      const payload = await getBody(req, { maxBytes: adminBodyLimit });
      if (typeof payload.data?.enabled !== 'boolean') throw problem(400,'invalid_enabled');
      try {
        writeJsonAtomic(autoTestFile, {
          enabled: payload.data.enabled,
          updatedAt: new Date().toISOString(),
          knownAccountIds: [...knownAccountIds],
          newlyJoinedIds: [...newlyJoinedIds]
        });
      } catch { throw problem(503, 'auto_test_persist_failed'); }
      setting.error = '';
      autoTestEnabled = payload.data.enabled;
      json(res,200,{enabled:autoTestEnabled});
      return;
    }
    if (route==='/rest/release' && req.method==='POST') {
      if (req.headers['x-confirm-release']!=='1') throw problem(403,'confirmation_required');
      const payload = await getBody(req, { maxBytes: adminBodyLimit });
      const id = String(payload.data?.id || '');
      if (!/^[a-f0-9]{6,12}$/.test(id)) throw problem(400,'invalid_rest_id');
      const { force = false, retest = true } = payload.data;
      if (typeof force !== 'boolean' || typeof retest !== 'boolean') throw problem(400, 'invalid_release_flags');
      const record = await restTransaction(async () => {
        const target = rest.get(resolveAccountId(id));
        if (!target) throw problem(404,'rest_record_missing');
        const remaining = rest.remaining(target.id, nowImpl());
        if (!force && remaining > 0) throw problem(409,'rest_not_ready',Math.ceil(remaining/1000));
        const entry = lastAccounts.get(target.id) || pool.entries.get(target.id);
        if (!entry) throw problem(404,'account_not_found');
        await restDisabling.get(target.id);
        await saveProxiesLocked(new Set([target.id]));
        try {
          await enableAccount({id: target.id, user: entry.user || target.user, pin: entry.pin});
        } catch (error) {
          pool.markOff(target.id);
          await saveProxiesLocked();
          throw problem(503, timedOut(error) ? 'relay_timeout' : error?.code || 'magpie_enable_failed');
        }
        try {
          await commitRemoval(target.id);
        } catch (error) {
          queueRestDisable(entry, target.id);
          throw error;
        }
        return { record: target, account: entry };
      });
      const wasRevoked = record.record.kind === 'revoked';
      const quotaRefreshed = wasRevoked ? false : await tryRefreshAccountQuota(record.account);
      if (retest) {
        newlyJoinedIds.add(record.record.id);
        persistAutoTestState();
      }
      await sync();
      if (retest) {
        triggerImmediateNewAccountTest();
      }
      json(res,200,{released:true,forced:force,id:record.record.id,kind:record.record.kind,pendingRelogin:wasRevoked,retestQueued:Boolean(retest),quotaRefreshed});
      return;
    }
    if (route==='/rest/remove' && req.method==='POST') {
      if (req.headers['x-confirm-rest']!=='1') throw problem(403,'confirmation_required');
      const payload = await getBody(req, { maxBytes: adminBodyLimit });
      const id = String(payload.data?.id || '');
      if (!/^[a-f0-9]{6,12}$/.test(id)) throw problem(400,'invalid_rest_id');
      const record = await restTransaction(async () => {
        const target = rest.get(resolveAccountId(id));
        if (!target) throw problem(404,'rest_record_missing');
        if (lastAccounts.has(target.id) || pool.entries.has(target.id)) throw problem(409,'account_still_present');
        await saveProxiesLocked(new Set([target.id]));
        await commitRemoval(target.id);
        return target;
      });
      json(res,200,{removed:true,id:record.id,user:record.user});
      return;
    }
    if (route==='/test/luna' && req.method==='POST') {
      if (req.headers['x-confirm-test']!=='1') throw problem(403,'confirmation_required');
      const payload = await getBody(req, { maxBytes: adminBodyLimit });
      const id = String(payload.data?.id || '');
      if (!/^[a-f0-9]{6,12}$/.test(id)) throw problem(400,'invalid_account_id');
      const test = await startLunaTest(resolveAccountId(id));
      json(res,202,{accepted:true,test, persistenceError: testsPersistError || history.error || undefined});
      return;
    }
    if (req.method === 'GET' && route === '/') {
      res.writeHead(200,{'content-type':'text/html; charset=utf-8','cache-control':'no-store',
        'content-security-policy':"default-src 'none'; style-src 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"});
      res.end(readFileSync(dashboard));
      return;
    }
    if (req.method==='GET' && route==='/anime.umd.js') {
      const asset=new URL('../page/anime.umd.js',import.meta.url);
      let content;
      try {content=readFileSync(asset);} catch {throw problem(404,'motion_unavailable');}
      res.writeHead(200,{'content-type':'text/javascript; charset=utf-8','x-content-type-options':'nosniff'});
      res.end(content);
      return;
    }
    if (req.method === 'GET' && (route === '/health' || route === '/stats')) {
      const stats = pool.report();
      stats.rest = rest.report(lastAccounts, nowImpl(), { isolatedUsers: isolatedProxyUsers });
      stats.restDurationMs = rest.restMs;
      stats.revokedRestDurationMs = REVOKED_REST_MS;
      stats.tests = tests.slice(0, 100).map(test => {
        if (!test.continuation?.pending) return test;
        const round = continuationRounds.get(test.id);
        if (autoTestEnabled && round && nowImpl() - round.lastAt <= roundTimeoutMs &&
            round.runs.at(-1)?.jobId === test.jobId && isAutoTestEligible(pool.entries.get(test.id))) return test;
        return { ...test, continuation: { ...test.continuation, pending: false } };
      });
      const restById = new Map(stats.rest.map(record => [record.id, record]));
      for (const account of stats.accounts) {
        const mark = restById.get(account.fullId ?? account.id);
        if (!mark) continue;
        account.lunaMarked = true;
        account.restSince = mark.restSince;
        account.restRemainingMs = mark.remainingMs;
        account.restCanRelease = mark.canRelease;
        account.proxyIsolated = mark.proxyIsolated;
      }
      Object.assign(stats, quotaStats);
      stats.restIsolationErrors = [...restIsolationErrors.values()];
      stats.restProxySyncError = restProxySyncError;
      stats.restUnisolatedUsers = [...new Set(currentRestUsers().map(normalize))]
        .filter(key => !isolatedProxyUsers.has(key)).sort();
      stats.restIsolated = !rest.lastLoadError && !failedMarks.size && restIsolationErrors.size === 0 && !restProxySyncError && stats.restUnisolatedUsers.length === 0;
      stats.restPersistError = rest.lastPersistError || failedMarks.values().next().value?.error || '';
      stats.restLoadState = rest.loadState;
      stats.restLoadError = rest.lastLoadError;
      stats.testsLoadError = pending.error || history.error;
      stats.testsPersistError = testsPersistError;
      stats.cooldownLoadError = cooldown.error;
      stats.autoTestLoadError = setting.error;
      stats.continuationLoadError = continuationLoadError;
      stats.persistenceError = rest.lastLoadError || stats.restPersistError || setting.error || stats.testsLoadError ||
        testsPersistError || cooldown.error || cooldownPersistError || continuationLoadError || continuationError;
      const nextCand = pickAutoLunaCandidate(nowImpl());
      stats.autoTest = {
        loadError: setting.error,
        enabled: autoTestEnabled,
        intervalMs: autoTestIntervalMs,
        failCooldownMs: autoTestFailCooldownMs,
        running: testBusy(),
        lastRunAt: autoTestLastRunAt || null,
        lastTarget: autoTestLastTarget,
        lastError: autoTestLastError || '',
        pendingNewCount: [...newlyJoinedIds].filter(id => pool.entries.has(id) && !rest.get(id)).length,
        nextCandidate: nextCand ? { id: nextCand.id.slice(0, 6), email: nextCand.email } : null
      };
      stats.omitted = omitted;
      stats.audioRejects = audioRejects;
      stats.audioVerifyHolds = [...audioVerifyHolds.values()].map(hold => ({ id: hold.id, user: hold.user }));
      for (const account of stats.accounts) {
        const fullId = account.fullId ?? account.id;
        account.audioVerifyPending = audioVerifyHolds.has(fullId);
        account.pendingRelogin = Boolean(rest.isPendingRelogin(lastAccounts.get(fullId)?.user || account.email));
      }
      stats.relayPort = RELAY_PORT;
      stats.available = stats.healthy ? stats.accounts.filter(a => a.state === 'ready').length : 0;
      stats.evaluating=evaluating();
      stats.ready = stats.healthy && stats.available > 0;
      json(res,route === '/health' && !stats.ready ? 503 : 200,stats);
      return;
    }
    if (!methods.has(req.method+' '+route)) throw problem(404,'unknown_route');
    if (!req.headers.authorization && !req.headers['x-api-key']) throw problem(401,'missing_authorization');
    if (req.headers['x-magpie-account']) throw problem(400,'use_magpie_for_manual_pin');
    if (req.method === 'POST' && !/^application\/json\b/i.test(req.headers['content-type'] || '')) throw problem(415,'json_required');
    if (inflight >= 48) throw problem(503,'relay_full',5);
    const controller = new AbortController();
    res.once('close',() => { if (!res.writableFinished) controller.abort(); });
    inflight++;
    let reserved = 0;
    try {
      let prepared = {};
      if (req.method === 'POST') {
        const estimate = req.headers['content-encoding'] || !req.headers['content-length'] ? 67108864 : Number(req.headers['content-length']);
        if (bytes + estimate > 268435456) throw problem(503,'buffer_full',3);
        reserved = estimate;
        bytes += reserved;
        prepared = prepare(await getBody(req), req.headers);
        bytes += prepared.raw.length - reserved;
        reserved = prepared.raw.length;
        omitted += prepared.filtered || 0;
        if (prepared.job.model.startsWith('codex/') && !pool.healthy()) await sync();
      }
      await forward(req,res,port,route,prepared,pool,controller.signal,isolateAudioUnsupported,isolateRevoked);
    } finally { inflight--; bytes -= reserved; }
  }
  const server = http.createServer((req,res) => {
    handle(req,res).catch(err => {
      req.resume();
      const code = err.status ? err.code : 'upstream_unavailable';
      const message = code === 'rest_proxy_isolated' ? '该账号仍被代理隔离，请先移出静置区再测试。' : code;
      json(res,err.status || 502,{error:{message,type:'relay_error',code}},err.wait);
    });
  });
  server.on('listening',() => { sync(); timer = setInterval(sync,interval); timer.unref(); restTimer = setInterval(enforceRest,restInterval); restTimer.unref(); testTimer = setInterval(pollLunaTests,2000); testTimer.unref(); autoTestTimer = setInterval(() => maybeRunAutoLunaTest(), autoTestTickMs); autoTestTimer.unref(); });
  server.on('close',() => {
    closed = true;
    lifetime.abort();
    clearInterval(timer); clearInterval(restTimer); clearInterval(testTimer); clearInterval(autoTestTimer); clearTimeout(continuationTimer);
    for (const timer of audioVerifyTimers.values()) clearTimeout(timer);
    audioVerifyTimers.clear();
    for (const test of pool.reservations.values()) pool.unreserve(test);
    if (testsPersistError && !testDispatchLock) saveTests();
    pool.flush();
  });
  return {server,pool,sync,enforceRest,rest,getTests:() => tests,pickAutoLunaCandidate,maybeRunAutoLunaTest,pollLunaTests,handleCompletedTest};
}

if (import.meta.main) {
  const {server} = createRelay({cooldownFile: join(DATA_DIR, 'cooldown.json')});
  server.on('error', err => {
    console.error('Magpie Relay failed to listen on ' + RELAY_PORT, err?.code || err?.message || err);
    process.exitCode = 1;
  });
  server.listen(RELAY_PORT,host,() => console.log('Magpie Relay http://127.0.0.1:' + RELAY_PORT));
  for (const signal of ['SIGINT','SIGTERM']) process.on(signal,() => server.close());
}
