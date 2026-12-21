import http from 'node:http';
import { readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs';
import { once } from 'node:events';
import { homedir } from 'node:os';
import { join, dirname } from 'node:path';
import { reports } from './reports.mjs';
import { runSuite } from './evaluate.mjs';
import { RELAY_PORT, DATA_DIR } from './config.mjs';
import { Pool, problem, deduplicateCodexCards } from './pool.mjs';
import { getBody, prepare, Monitor } from './protocol.mjs';
import { RestRegistry, idOf, emailOf, emailKeyOf, normalize, topModelOf, hasFullSamples, decideRoundTopModel } from './rest.mjs';

export { RELAY_PORT };
const magpieTimeoutMs = 8000;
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
const hop = ['connection','keep-alive','transfer-encoding','proxy-authenticate','proxy-authorization','te','trailer','upgrade','host','cookie','set-cookie','x-magpie-account','x-relay-evaluation','forwarded','x-forwarded-for'];

function readTestsFile(testsFile) {
  try {
    const data = JSON.parse(readFileSync(testsFile, 'utf8'));
    return Array.isArray(data?.tests) ? data.tests : [];
  } catch {
    return [];
  }
}

function writeJsonAtomic(file, data) {
  mkdirSync(dirname(file), {recursive: true});
  const temp = `${file}.${process.pid}.tmp`;
  writeFileSync(temp, JSON.stringify(data));
  renameSync(temp, file);
}

function writeTestsFile(tests, testsFile) {
  try {
    writeJsonAtomic(testsFile, {version: 1, tests});
  } catch (error) {
    console.error('Could not save fingerprint tests', error?.code || error?.message || error);
  }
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
  let providersData;
  try {
    providersData = JSON.parse(readFileSync(join(configDir, 'providers.json'), 'utf8'));
  } catch {
    throw problem(503, 'magpie_providers_config_unavailable');
  }
  const list = Array.isArray(providersData) ? providersData : providersData?.providers;
  const codex = Array.isArray(list) ? list.find(item => item?.id === 'codex') : null;
  if (!codex) throw problem(503, 'magpie_codex_provider_missing');
  const { next, changed, isolatedUsers, unisolatedUsers } = computeRestAccountProxies(codex.accountProxies, restUsers, blackholeProxy);
  if (!changed) return { changed: false, isolatedUsers, unisolatedUsers };
  const cookie = await getMagpieWebCookie({ configDir, webPort, fetchImpl });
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

async function forward(req,res,port,route,prepared,pool,signal,onAudioUnsupported) {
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
      const stream = /text\/event-stream/i.test(out['content-type'] || '');
      monitor = new Monitor(source.statusCode,out,stream);

      if (lease && attempt===0 && !job.previous && !evaluation && source.statusCode===529 &&
          !monitor.result.retryMs && !stream && pool.entries.size>1) {
        const parts=[];
        for await (const part of source) {
          parts.push(part);
          monitor.write(part);
        }
        result=monitor.finish();
        const alternative=[...pool.entries.values()].some(entry=>entry.id!==lease.id &&
          entry.models.has(job.model.slice(6)) && pool.state(entry,job.model)==='ready');
        if (!result.retryMs && alternative && result.status===529) {
          exclude=lease.id;
          continue;
        }
        res.writeHead(source.statusCode,out);
        res.end(Buffer.concat(parts));
        return;
      }
      if (lease) out['x-relay-slot'] = lease.id.slice(0,6);
      res.writeHead(source.statusCode,out);
      for await (const part of source) {
        if (lease) monitor.write(part);
        if (!res.write(part)) await once(res,'drain',{signal});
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
      if (lease && !lease.released) pool.release(lease,{...result,response:responseKey(result.response),quality:result.quality});
      if (lease && result.audioUnsupported === true && ['codex/gpt-6.3-astra','gpt-6.3-astra'].includes(job?.model)) {
        onAudioUnsupported?.(lease, result);
      }
    }
  }
}

const defaultAutoTestFile = process.env.MAGPIE_RELAY_AUTO_TEST_FILE || join(DATA_DIR, 'auto-test.json');
function readAutoTestSetting(file = defaultAutoTestFile) {
  try {
    const data = JSON.parse(readFileSync(file, 'utf8'));
    if (typeof data?.enabled === 'boolean') return data.enabled;
  } catch {}
  return process.env.CODEX_RELAY_AUTO_TEST !== '0';
}
function writeAutoTestSetting(enabled, file = defaultAutoTestFile) {
  try {
    mkdirSync(dirname(file), { recursive: true });
    const temp = `${file}.${process.pid}.tmp`;
    writeFileSync(temp, JSON.stringify({ enabled: Boolean(enabled), updatedAt: new Date().toISOString() }));
    renameSync(temp, file);
  } catch (error) {
    console.error('Could not save auto-test setting', error?.code || error?.message || error);
  }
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
  port=3425, testsFile=defaultTestsFile, fingerprintPort=defaultFingerprintPort,
  pool=new Pool(), interval=15000, restInterval=15000, disableAccount=disableMagpieAccount,
  enableAccount=enableMagpieAccount, syncRestProxies=syncMagpieRestProxies, rest=new RestRegistry(),
  autoTestEnabled:initialAutoTestEnabled, autoTestIntervalMs=defaultAutoTestIntervalMs,
  autoTestFailCooldownMs=30*60000, autoTestTickMs=30000, continuationDelayMs=5000,
  continuationFile=defaultContinuationFile, autoTestFile=defaultAutoTestFile, startTestImpl=null, nowImpl=Date.now
}={}) {
  if (!pool.disableAccount) pool.disableAccount = disableAccount;
  let refreshing;
  let timer;
  let restTimer;
  let autoTestTimer;
  let restChecking = false;
  const restDisabling = new Map();
  const restDisableNext = new Map();
  const restIsolationErrors = new Map();
  const isolatedProxyUsers = new Set(
    syncRestProxies === syncMagpieRestProxies ? readInitialIsolatedUsers() : []
  );
  const pendingMarks = new Map();
  const isRested = pool.isRested?.bind(pool);
  pool.isRested = entry => Boolean(pendingMarks.has(entry.id) || rest.get(entry.id) ||
    rest.hasUser(entry.user) || isolatedProxyUsers.has(normalize(entry.user)) || isRested?.(entry));
  let proxySyncChain = Promise.resolve();
  let pendingTransaction = null;
  let proxySyncDirty = false;
  let syncingSignature = null;
  let restProxySyncing = false;
  let restProxySyncNext = 0;
  let restProxySyncError = '';
  let lastRestSignature = null;
  let lastAccounts = new Map();
  let tests = readTestsFile(testsFile);
  let testTimer;
  let testPolling = false;
  let autoTestEnabled = typeof initialAutoTestEnabled === 'boolean' ? initialAutoTestEnabled : readAutoTestSetting(autoTestFile);
  let testDispatchLock = false;
  const testBusy = () => testDispatchLock || tests.some(isPendingJob);
  let autoTestLastRunAt = 0;
  let autoTestLastTarget = null;
  let autoTestLastError = '';
  const knownAccountIds = new Set();
  let emptyAccountReads = 0;
  const newlyJoinedIds = new Set();
  const continuationRounds = new Map();
  let continuationError = '';
  let continuationTimer;
  loadContinuations();
  let hasSyncedOnce = false;
  let fingerprintToken = '';
  let inflight = 0;
  let bytes = 0;
  let omitted = 0;
  let audioRejects = 0;
  let quotaStats = { quotaErrors: 0, restBlockedQuotaCount: 0, restTotalCount: rest.records.size };
  let evaluation;
  let evaluationError='';
  async function metadata(path) {
    const response = await fetch('http://'+host+':'+port+'/v1/magpie/'+path,{
      redirect:'error', headers:{authorization:'Bearer magpie'}, signal:AbortSignal.timeout(magpieTimeoutMs)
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
    const users = currentRestUsers(excluded);
    try {
      const result = await syncRestProxies?.(users);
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
    if (!syncRestProxies) return;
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

  function commitRemoval(id) {
    rest.remove(id, { now: nowImpl(), recordCleared: true });
    restIsolationErrors.delete(id);
    restDisableNext.delete(id);
    clearContinuation(id);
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
        commitRemoval(id);
        newlyJoinedIds.add(id);
      }
      return true;
    });
  }

  async function applyRest(accounts, scan, beforeDrain) {
    while (pendingTransaction) await pendingTransaction;
    if (syncRestProxies === syncMagpieRestProxies) setIsolatedUsers(readInitialIsolatedUsers());
    lastAccounts = new Map((accounts || []).filter(account => account?.pin).map(account => [idOf(account.pin), account]));
    const enabledCount = [...lastAccounts.values()].filter(a => a?.on === true).length;
    const result = rest.enforce(accounts, nowImpl(), {scan});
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
    } else if (rest.records.size || lastRestSignature !== null || restProxySyncError || result.prunedMissing.length) {
      queueRestProxySync(result.changed);
    }
    return result;
  }
  function trackNewAccounts(accounts) {
    const currentIds = new Set();
    for (const account of accounts || []) {
      if (account?.provider !== 'codex' || account?.kind !== 'account' || !account.pin) continue;
      const id = idOf(account.pin);
      currentIds.add(id);
      if (hasSyncedOnce && !knownAccountIds.has(id) && !rest.get(id)) {
        newlyJoinedIds.add(id);
      }
      knownAccountIds.add(id);
    }
    if (hasSyncedOnce || currentIds.size > 0) {
      for (const id of [...knownAccountIds]) {
        if (!currentIds.has(id)) knownAccountIds.delete(id);
      }
    }
    hasSyncedOnce = true;
    for (const id of [...newlyJoinedIds]) {
      if (!currentIds.has(id)) newlyJoinedIds.delete(id);
    }
  }
  function triggerImmediateNewAccountTest() {
    if (!autoTestEnabled || !newlyJoinedIds.size || testBusy()) return;
    const hasEligibleNew = [...newlyJoinedIds].some(id => isAutoTestEligible(pool.entries.get(id)));
    if (hasEligibleNew) {
      queueMicrotask(() => { maybeRunAutoLunaTest(); });
    }
  }
  // Both refresh paths observe the same upstream account list.
  function transientEmpty(accounts) {
    if (accounts.length || !knownAccountIds.size) {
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
      if (blocked.has(user)) restBlockedQuotaCount++;
      else if (active.has(user)) quotaErrors++;
    }
    return { quotaErrors, restBlockedQuotaCount, restTotalCount: rest.records.size };
  }
  function sync(observedAccounts) {
    if (refreshing) return refreshing;
    pruneContinuations(nowImpl());
    refreshing = Promise.all([observedAccounts ?? metadata('accounts?provider=codex&models=1'), metadata('quotas/cards')])
      .then(async ([accounts,cards]) => {
        if (transientEmpty(accounts)) return;
        const quotas = deduplicateCodexCards(cards);
        await applyRest(accounts, true, blocked => pool.replace(accounts, quotas, blocked));
        quotaStats = countQuotaErrors(quotas);
        triggerImmediateNewAccountTest();
      }).catch(() => {
        quotaStats = { quotaErrors: null, restBlockedQuotaCount: 0, restTotalCount: rest.records.size };
        pool.markSyncFailed();
      }).finally(() => { refreshing = undefined; });
    return refreshing;
  }
  async function enforceRest() {
    if (restChecking || refreshing) return;
    restChecking = true;
    try {
      const accounts = await metadata('accounts?provider=codex&models=1');
      if (refreshing) return;
      // Use this exact observation for the full refresh, without counting it twice.
      if (!accounts.length && knownAccountIds.size) return await sync(accounts);
      emptyAccountReads = 0;
      const result = await applyRest(accounts, false);
      if (result.changed) await sync();
    } catch {
    } finally {
      restChecking = false;
    }
  }
  function findTestAccount(id) {
    const wanted = String(id || '').toLowerCase();
    for (const [key, account] of lastAccounts) {
      if (key === wanted || key.startsWith(wanted)) return {id: key, account};
    }
    for (const [key, entry] of pool.entries) {
      if (key === wanted || key.startsWith(wanted)) {
        return {id: key, account: {id: key, user: entry.user, pin: entry.pin, on: entry.enabled}};
      }
    }
    return null;
  }
  async function getFingerprintToken(force = false) {
    if (fingerprintToken && !force) return fingerprintToken;
    const response = await fetch('http://127.0.0.1:' + fingerprintPort + '/', {signal: AbortSignal.timeout(4000)});
    if (!response.ok) throw problem(503, 'fingerprint_unavailable');
    const html = await response.text();
    const match = html.match(/window\.__FINGERPRINT__=(\{.*?\})<\/script>/s);
    if (!match) throw problem(503, 'fingerprint_unavailable');
    const token = JSON.parse(match[1]).token;
    if (!token) throw problem(503, 'fingerprint_unavailable');
    fingerprintToken = token;
    return token;
  }
  async function fingerprintApi(path, {method = 'GET', body, retried = false, beforeSend} = {}) {
    const token = await getFingerprintToken();
    beforeSend?.();
    const response = await fetch('http://127.0.0.1:' + fingerprintPort + '/api/' + path, {
      method,
      redirect: 'error',
      headers: {authorization: 'Bearer ' + token, ...(body ? {'content-type': 'application/json'} : {})},
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(10000)
    });
    if (response.status === 401 && !retried) {
      fingerprintToken = '';
      return fingerprintApi(path, {method, body, retried: true, beforeSend});
    }
    if (!response.ok) {
      if (response.status === 409) throw problem(409, 'fingerprint_busy');
      if (response.status === 404) throw problem(404, 'fingerprint_job_missing');
      if (response.status === 503) throw problem(503, 'fingerprint_unavailable');
      throw problem(503, 'fingerprint_request_failed');
    }
    return response.json();
  }
  function saveTests() {
    tests = tests.slice(0, 200);
    writeTestsFile(tests, testsFile);
  }
  function saveContinuations() {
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
      if (now - round.lastAt <= roundTimeoutMs) continue;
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
        continuationRounds.set(id, round);
      }
      pruneContinuations(nowImpl());
    } catch (error) {
      if (error?.code === 'ENOENT') return;
      continuationError = String(error?.code || 'continuation_load_failed');
      console.error('Could not load continuations', continuationError);
    }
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
  function isAutoTestEligible(entry) {
    if (!entry) return false;
    const raw = lastAccounts.get(entry.id);
    if (!raw || raw.on !== true || entry.enabled !== true) return false;
    if (pool.state(entry) !== 'ready') return false;
    if (rest.get(entry.id) || rest.hasUser(entry.user)) return false;
    if (isolatedProxyUsers.has(normalize(entry.user))) return false;
    return true;
  }
  function pickAutoLunaCandidate(now = nowImpl()) {
    if (!autoTestEnabled || !pool.healthy() || evaluation || lastAccounts.size === 0) return null;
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
  async function startLunaTest(id, { auto = false } = {}) {
    if (testBusy()) throw problem(409, 'test_running');
    testDispatchLock = true;
    try {
      const found = findTestAccount(id);
      if (!found) throw problem(404, 'account_not_found');
      const { account } = found;
      if (!account?.user) throw problem(400, 'missing_account_user');
      const user = normalize(account.user);
      function checkTarget() {
        if (auto) {
          const entry = pool.entries.get(found.id);
          if (!autoTestEnabled || evaluation || !pool.healthy() || !isAutoTestEligible(entry) ||
              normalize(entry.user) !== user) throw problem(409, 'auto_test_ineligible');
        } else {
          if (isolatedProxyUsers.has(user)) throw problem(409, 'rest_proxy_isolated');
          const remaining = rest.remaining(found.id, nowImpl());
          if (remaining > 0) throw problem(409, 'rest_not_ready', Math.ceil(remaining / 1000));
        }
      }
      checkTarget();
      const payload = {
        targets: [{model: 'codex/gpt-6.3-astra', account: account.user, accountName: account.user}],
        api: 'auto', effort: 'low', serviceTier: 'default', strict: false,
        targetParallel: 1, sampleParallel: 3, deadlineSeconds: 600
      };
      const test = {
        id: found.id, user: account.user, email: emailOf(account.user), jobId: null,
        state: 'running', auto, startedAt: new Date(nowImpl()).toISOString(), finishedAt: null,
        decision: null, prediction: null, probability: null, rankingScore: null, astraScore: null,
        usedOutputs: null, totalSamples: null, truncatedSamples: 0, error: null
      };
      try {
        if (auto && startTestImpl) {
          const started = await startTestImpl(found.id, { auto });
          if (started && !tests.includes(started)) {
            tests.unshift(started);
            saveTests();
          }
          newlyJoinedIds.delete(found.id);
          return started;
        }
        const job = await fingerprintApi('jobs', { method: 'POST', body: payload, beforeSend: checkTarget });
        if (!job?.id) throw problem(503, 'fingerprint_job_failed');
        test.jobId = job.id;
      } catch (error) {
        if (auto && error?.code !== 'auto_test_ineligible') {
          tests.unshift({ ...test, state: 'failed', creationFailed: true, finishedAt: new Date(nowImpl()).toISOString(),
            error: String(error?.code || error?.message || 'fingerprint_job_failed') });
          newlyJoinedIds.delete(found.id);
          saveTests();
        }
        if (timedOut(error)) throw problem(504, 'relay_timeout');
        throw error;
      }
      tests.unshift(test);
      newlyJoinedIds.delete(found.id);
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
    if (continuationDelayMs <= 0) {
      queueMicrotask(() => { maybeRunAutoLunaTest(); });
      return;
    }
    continuationTimer = setTimeout(() => { maybeRunAutoLunaTest(); }, continuationDelayMs);
    continuationTimer.unref?.();
  }
  function isClearedTest(test) {
    return rest.isClearedDiagnosis(test.user, { job: test.jobId, createdAt: test.startedAt });
  }
  function isolateAudioUnsupported(lease) {
    audioRejects++;
    const id = lease.id;
    const account = lastAccounts.get(id) || { id, user: lease.user || pool.entries.get(id)?.user, pin: lease.pin };
    if (!account?.user) return;
    const userLower = normalize(account.user);
    pool.markOff(id);
    pendingMarks.set(id, (pendingMarks.get(id) || 0) + 1);
    const work = restTransaction(async () => {
      clearContinuation(id);
      rest.mark(id, account.user, {
        prediction: 'gpt-5.6-luna',
        usedOutputs: null,
        probability: null,
        job: 'audio-unsupported'
      }, nowImpl());
      pool.markOff(id);
      try {
        await saveProxiesLocked();
      } catch {
        console.error('Magpie audio-unsupported proxy sync failed', restProxySyncError);
      }
      const enabledCount = [...lastAccounts.values()].filter(a => a?.on === true).length;
      if (!(enabledCount <= 1 && account.on === true && isolatedProxyUsers.has(userLower))) {
        queueRestDisable(account, id);
      }
    }).finally(() => {
      const count = pendingMarks.get(id) - 1;
      if (count) pendingMarks.set(id, count);
      else pendingMarks.delete(id);
      pool.drain();
      void sync();
    });
    return work;
  }
  async function isolateAsLuna(test, verdict, now) {
    while (pendingTransaction) await pendingTransaction;
    if (isClearedTest(test)) return;
    rest.mark(test.id, test.user, {
      prediction: verdict?.winner || topModelOf(test) || 'gpt-5.6-luna',
      usedOutputs: test.usedOutputs,
      probability: null,
      job: test.jobId
    }, now);
    pool.markOff(test.id);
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
    // 1. 3/3 full samples -> decide immediately by top model only (ignore score/probability)
    if (hasFullSamples(test)) {
      clearContinuation(test.id);
      const top = topModelOf(test);
      test.roundVerdict = { decided: Boolean(top), winner: top, counts: top ? { [top]: 1 } : {}, validRuns: top ? 1 : 0, isLuna: top === 'gpt-5.6-luna' };
      test.continuation = null;
      if (top === 'gpt-5.6-luna') {
        await isolateAsLuna(test, test.roundVerdict, now);
      }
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
      const pending = autoTestEnabled && isAutoTestEligible(pool.entries.get(test.id));
      test.continuation = { attempt: round.runs.length, maxAttempts: 3, pending };
      test.roundVerdict = null;
      if (pending) scheduleContinuation();
      return;
    }
    const verdict = decideRoundTopModel(round.runs);
    clearContinuation(test.id);
    test.continuation = { attempt: round.runs.length, maxAttempts: 3, pending: false };
    test.roundVerdict = verdict;
    if (verdict.isLuna) {
      await isolateAsLuna(test, verdict, now);
    }
  }
  async function pollLunaTests() {
    if (testPolling) return;
    const running = tests.filter(isPendingJob);
    if (!running.length) return;
    testPolling = true;
    let changed = false;
    try {
      for (const test of running) {
        let job;
        try {
          job = await fingerprintApi('jobs/' + encodeURIComponent(test.jobId));
        } catch {
          // Transient failures and missing jobs share the same local deadline.
        }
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
        await handleCompletedTest(test, now);
      }
    } finally {
      if (changed) saveTests();
      testPolling = false;
    }
  }
  async function handle(req,res) {
    const authority = req.headers.host;
    const local = req.socket.localPort;
    if (!['127.0.0.1:'+local,'localhost:'+local].includes(authority) ||
        (req.headers.origin && req.headers.origin !== 'http://'+authority) ||
        req.headers['sec-fetch-site'] === 'cross-site') throw problem(403,'local_only');
    const route = req.url.split('?')[0];
    if (route==='/evaluation' && req.method==='POST') {
      if (req.headers.origin!=='http://'+authority || req.headers['x-confirm-evaluation']!=='run-six' ||
          req.headers['sec-fetch-site']!=='same-origin') throw problem(403,'local_confirmation_required');
      req.resume();
      if (evaluation || reports().lockAt) throw problem(409,'evaluation_running');
      if (!pool.healthy() || pool.delay('all')) throw problem(503,'pool_not_ready');
      evaluationError='';
      evaluation=runSuite('relay','high').catch(()=>{ evaluationError='evaluation_failed'; })
        .finally(()=>{evaluation=undefined;});
      json(res,202,{accepted:true});
      return;
    }
    if (route==='/evaluation' && req.method==='GET') {
      json(res,200,{...reports(),running:Boolean(evaluation),error:evaluationError});
      return;
    }
    if (route==='/rest/mark' && req.method==='POST') {
      if (req.headers['x-confirm-rest']!=='1') throw problem(403,'confirmation_required');
      const payload = await getBody(req);
      const id = String(payload.data?.id || '');
      if (!/^[a-f0-9]{6,12}$/.test(id)) throw problem(400,'invalid_account_id');
      const found = findTestAccount(id);
      if (!found) throw problem(404,'account_not_found');
      const account = found.account;
      if (!account?.user) throw problem(400,'missing_account_user');
      const userLower = normalize(account.user);
      // Also block selection while an earlier proxy write holds the chain.
      pendingMarks.set(found.id, (pendingMarks.get(found.id) || 0) + 1);
      try {
        await restTransaction(async () => {
          const latestTest = tests.find(t => t.id === found.id || normalize(t.user) === userLower);
          // mark replaces records, never mutates their values. Preserve map order on rollback.
          const prevRecords = rest.get(found.id) ? new Map(rest.records) : null;
          const prevCleared = new Map(rest.cleared);
          const entry = pool.entries.get(found.id);
          const prevPool = entry && { enabled: entry.enabled, reason: entry.reason };
          pool.markOff(found.id);
          rest.mark(found.id, account.user, {
            prediction: latestTest?.prediction || 'gpt-5.6-luna',
            usedOutputs: latestTest?.usedOutputs ?? null,
            probability: latestTest?.probability ?? null,
            job: latestTest?.jobId || 'manual'
          }, nowImpl());
          try {
            await saveProxiesLocked();
          } catch (error) {
            rest.remove(found.id, { recordCleared: false, persist: false });
            if (prevRecords) rest.records = prevRecords;
            rest.cleared = prevCleared;
            rest.persist();
            if (entry) Object.assign(entry, prevPool);
            throw error;
          }
          const enabledCount = [...lastAccounts.values()].filter(a => a?.on === true).length;
          if (!(enabledCount <= 1 && account.on === true && isolatedProxyUsers.has(userLower))) {
            queueRestDisable(account, found.id);
          }
        });
      } finally {
        const count = pendingMarks.get(found.id) - 1;
        if (count) pendingMarks.set(found.id, count);
        else pendingMarks.delete(found.id);
        pool.drain();
      }
      await sync();
      json(res,200,{marked:true,id:found.id,isolated:isolatedProxyUsers.has(userLower)});
      return;
    }
    if (route==='/test/auto' && req.method==='POST') {
      if (req.headers['x-confirm-test']!=='1') throw problem(403,'confirmation_required');
      const payload = await getBody(req);
      if (typeof payload.data?.enabled !== 'boolean') throw problem(400,'invalid_enabled');
      autoTestEnabled = payload.data.enabled;
      writeAutoTestSetting(autoTestEnabled, autoTestFile);
      json(res,200,{enabled:autoTestEnabled});
      return;
    }
    if (route==='/rest/release' && req.method==='POST') {
      if (req.headers['x-confirm-release']!=='1') throw problem(403,'confirmation_required');
      const payload = await getBody(req);
      const id = String(payload.data?.id || '');
      if (!/^[a-f0-9]{6,12}$/.test(id)) throw problem(400,'invalid_rest_id');
      const force = Boolean(payload.data?.force);
      const retest = payload.data?.retest === undefined ? force : Boolean(payload.data?.retest);
      const record = await restTransaction(async () => {
        const target = rest.get(id);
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
        commitRemoval(target.id);
        return target;
      });
      await sync();
      if (retest) {
        newlyJoinedIds.add(record.id);
        triggerImmediateNewAccountTest();
      }
      json(res,200,{released:true,forced:force,id:record.id,retestQueued:Boolean(retest)});
      return;
    }
    if (route==='/rest/remove' && req.method==='POST') {
      if (req.headers['x-confirm-rest']!=='1') throw problem(403,'confirmation_required');
      const payload = await getBody(req);
      const id = String(payload.data?.id || '');
      if (!/^[a-f0-9]{6,12}$/.test(id)) throw problem(400,'invalid_rest_id');
      const record = await restTransaction(async () => {
        const target = rest.get(id);
        if (!target) throw problem(404,'rest_record_missing');
        if (lastAccounts.has(target.id) || pool.entries.has(target.id)) throw problem(409,'account_still_present');
        await saveProxiesLocked(new Set([target.id]));
        commitRemoval(target.id);
        return target;
      });
      json(res,200,{removed:true,id:record.id,user:record.user});
      return;
    }
    if (route==='/test/luna' && req.method==='POST') {
      if (req.headers['x-confirm-test']!=='1') throw problem(403,'confirmation_required');
      const payload = await getBody(req);
      const id = String(payload.data?.id || '');
      if (!/^[a-f0-9]{6,12}$/.test(id)) throw problem(400,'invalid_account_id');
      const test = await startLunaTest(id);
      json(res,202,{accepted:true,test});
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
      stats.tests = tests.slice(0, 100).map(test => {
        if (!test.continuation?.pending) return test;
        const round = continuationRounds.get(test.id);
        if (autoTestEnabled && round && nowImpl() - round.lastAt <= roundTimeoutMs &&
            round.runs.at(-1)?.jobId === test.jobId && isAutoTestEligible(pool.entries.get(test.id))) return test;
        return { ...test, continuation: { ...test.continuation, pending: false } };
      });
      const restByShort = new Map(stats.rest.map(record => [record.short, record]));
      for (const account of stats.accounts) {
        const mark = restByShort.get(account.id);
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
      stats.restIsolated = restIsolationErrors.size === 0 && !restProxySyncError && stats.restUnisolatedUsers.length === 0;
      stats.restPersistError = rest.lastPersistError;
      stats.persistenceError = stats.persistenceError || rest.lastPersistError || continuationError;
      const nextCand = pickAutoLunaCandidate(nowImpl());
      stats.autoTest = {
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
      stats.relayPort = RELAY_PORT;
      stats.available = stats.healthy ? stats.accounts.filter(a => a.state === 'ready').length : 0;
      stats.evaluating=Boolean(evaluation);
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
      await forward(req,res,port,route,prepared,pool,controller.signal,isolateAudioUnsupported);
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
  server.on('close',() => { clearInterval(timer); clearInterval(restTimer); clearInterval(testTimer); clearInterval(autoTestTimer); clearTimeout(continuationTimer); });
  return {server,pool,sync,enforceRest,rest,getTests:() => tests,pickAutoLunaCandidate,maybeRunAutoLunaTest,pollLunaTests,handleCompletedTest};
}

if (import.meta.main) {
  const file = join(DATA_DIR, 'cooldown.json');
  const temp = `${file}.${process.pid}.tmp`;
  let restored = {};
  try { restored = JSON.parse(readFileSync(file,'utf8')); }
  catch (err) { if (err.code !== 'ENOENT') throw err; }
  const pool = new Pool({restored,save: state => {
    try { mkdirSync(dirname(file),{recursive:true}); writeFileSync(temp,JSON.stringify(state)); renameSync(temp,file); }
    catch { console.error('Could not save cooldowns. They will be lost on restart.'); }
  }});
  const {server} = createRelay({pool});
  server.on('error', err => {
    console.error('Magpie Relay failed to listen on ' + RELAY_PORT, err?.code || err?.message || err);
    process.exitCode = 1;
  });
  server.listen(RELAY_PORT,host,() => console.log('Magpie Relay http://127.0.0.1:' + RELAY_PORT));
  for (const signal of ['SIGINT','SIGTERM']) process.on(signal,() => server.close());
}
