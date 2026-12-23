import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { Script } from 'node:vm';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, mkdirSync, writeFileSync, renameSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { once } from 'node:events';

import { newQuality, recordEvidence, evidenceState } from '../relay/evidence.mjs';
import { RestRegistry, REVOKED_REST_MS, hasSufficientLunaEvidence, isStrongPartialLuna, topModelOf, hasFullSamples, decideRoundTopModel, idOf } from '../relay/rest.mjs';
import { Pool, snapshot, deduplicateCodexCards } from '../relay/pool.mjs';
import { prepare, Monitor, isAudioUnsupportedError } from '../relay/protocol.mjs';
import { evaluateResponse, runSuite } from '../relay/evaluate.mjs';
import { reports } from '../relay/reports.mjs';
import { tasks, version } from '../relay/suite.mjs';
import { DATA_DIR } from '../relay/config.mjs';
import {
  RELAY_PORT,
  REST_BLACKHOLE_PROXY,
  computeRestAccountProxies,
  syncMagpieRestProxies,
  createRelay as createRelayImpl,
} from '../relay/server.mjs';

// Keep even timer-driven polling and test history inside this fixture.
function createRelay(options) {
  const dir = dirname(options.rest.file);
  return createRelayImpl({
    configDir: dir, dataDir: dir, cooldownFile: null, autoTestEnabled: false, autoTestFile: join(dir, 'auto-test.json'),
    ...options, testsFile: join(dir, 'tests.json'), fingerprintPort: options.port,
    continuationFile: join(dir, 'continuations.json')
  });
}

function makeTempDir() {
  return mkdtempSync(join(tmpdir(), 'magpie-relay-test-'));
}

function writeFixture(file, data) {
  const temp = `${file}.${process.pid}.tmp`;
  writeFileSync(temp, JSON.stringify(data));
  renameSync(temp, file);
}

function makeCard({ user, readAt, error = '', short = 10, week = 20 }) {
  return {
    provider: 'codex',
    user,
    readAt: new Date(readAt).toISOString(),
    error,
    windows: [
      { name: '5 hours', used: short, resetsAt: new Date(readAt + 3600_000).toISOString() },
      { name: '7 days', used: week, resetsAt: new Date(readAt + 86400_000).toISOString() },
    ],
  };
}

function makeAccount({ pin, user, on = true, models = ['gpt-6.3-astra'] }) {
  return { provider: 'codex', kind: 'account', pin, user, on, models };
}

test('I3: alternating mismatch pairs still trigger quarantine after 3 hits in 30m', () => {
  const rec = newQuality();
  const t0 = 1_700_000_000_000;
  recordEvidence(rec, { asked: 'gpt-6.3-astra', header: 'gpt-5.6-luna', body: null, identity: 'mismatch', effortMismatch: false }, t0);
  recordEvidence(rec, { asked: 'gpt-6.3-astra', header: 'gpt-5.5-mini', body: null, identity: 'mismatch', effortMismatch: false }, t0 + 60_000);
  assert.equal(rec.mismatchTimes.length, 2);
  assert.equal(rec.until, 0);
  recordEvidence(rec, { asked: 'gpt-6.3-astra', header: 'gpt-5.6-luna', body: null, identity: 'mismatch', effortMismatch: false }, t0 + 120_000);
  assert.equal(evidenceState(rec, t0 + 125_000), 'quarantined');
  assert.ok(rec.until > t0 + 120_000);
});

test('I2: non-AND top-model rule ignores score/probability and requires full 3/3 only for single-shot verdict', () => {
  assert.equal(topModelOf({ prediction: 'gpt-5.6-luna', usedOutputs: 1 }), 'gpt-5.6-luna');
  assert.equal(topModelOf({ prediction: 'gpt-5.6-luna', usedOutputs: 0 }), null);
  assert.equal(hasFullSamples({ state: 'completed', usedOutputs: 3, truncatedSamples: 0 }), true);
  assert.equal(hasFullSamples({ state: 'completed', usedOutputs: 3, truncatedSamples: 1 }), true);
  assert.equal(hasFullSamples({ state: 'failed', usedOutputs: 2, truncatedSamples: 1 }), false);
  assert.equal(hasSufficientLunaEvidence({ state: 'completed', prediction: 'gpt-5.6-luna', usedOutputs: 3, truncatedSamples: 1, probability: null }), true);
  assert.equal(hasSufficientLunaEvidence({ state: 'failed', prediction: 'gpt-5.6-luna', usedOutputs: 2, truncatedSamples: 2, probability: null }), false);
  assert.equal(hasSufficientLunaEvidence({ state: 'completed', prediction: 'gpt-6.3-astra', usedOutputs: 3, truncatedSamples: 0, probability: 0.99 }), false);
});

test('I2: RestRegistry.scanLatest ignores truncated/2-sample results and accepts clean 3-sample Luna', () => {
  const dir = makeTempDir();
  try {
    const jobsDir = join(dir, 'jobs');
    const restFile = join(dir, 'rest.json');
    const fs = mkdtempSync(join(tmpdir(), 'magpie-jobs-'));
    try {
      writeFileSync(join(fs, 'bad.json'), JSON.stringify({
        id: 'job-bad',
        createdAt: '2026-12-20T10:00:00Z',
        results: [{
          state: 'completed',
          target: { model: 'codex/gpt-6.3-astra', account: 'bad@example.com' },
          analysis: { prediction: 'gpt-5.6-luna', used_outputs: 2, probability: null },
          samples: [{ state: 'complete' }, { state: 'truncated' }, { state: 'truncated' }],
        }],
      }));
      writeFileSync(join(fs, 'good.json'), JSON.stringify({
        id: 'job-good',
        createdAt: '2026-12-20T10:01:00Z',
        results: [{
          state: 'completed',
          target: { model: 'codex/gpt-6.3-astra', account: 'good@example.com' },
          analysis: { prediction: 'gpt-5.6-luna', used_outputs: 3, probability: 0.999 },
          samples: [{ state: 'complete' }, { state: 'complete' }, { state: 'complete' }],
        }],
      }));
      const reg = new RestRegistry({ file: restFile, jobs: fs });
      const latest = reg.scanLatest();
      assert.equal(latest.has('bad@example.com'), false);
      assert.equal(latest.has('good@example.com'), true);
      assert.equal(latest.get('good@example.com').job, 'job-good');
    } finally {
      rmSync(fs, { recursive: true, force: true });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('C2: 529 and non-quota 429 only cool down; accountQuota 429 disables in Magpie', async () => {
  const disabled = [];
  const now = 1_700_000_000_000;
  const pool = new Pool({
    now: () => now,
    disableAccount: async (acct, status) => { disabled.push({ user: acct.user, status }); },
  });
  const accA = makeAccount({ pin: 'codex/a', user: 'a@example.com' });
  const accB = makeAccount({ pin: 'codex/b', user: 'b@example.com' });
  const accC = makeAccount({ pin: 'codex/c', user: 'c@example.com' });
  pool.replace(
    [accA, accB, accC],
    [
      makeCard({ user: 'a@example.com', readAt: now }),
      makeCard({ user: 'b@example.com', readAt: now }),
      makeCard({ user: 'c@example.com', readAt: now }),
    ],
  );

  const leaseA = pool.pick({ model: 'codex/gpt-6.3-astra' });
  pool.release(leaseA, { status: 529, accountQuota: false });
  const leaseB = pool.pick({ model: 'codex/gpt-6.3-astra' });
  pool.release(leaseB, { status: 429, accountQuota: false });
  const leaseC = pool.pick({ model: 'codex/gpt-6.3-astra' });
  pool.release(leaseC, { status: 429, accountQuota: true });

  await new Promise(r => setImmediate(r));
  assert.deepEqual(disabled, [{ user: leaseC.user, status: 429 }]);
  assert.ok(pool.delay(leaseA.id) > 0);
  assert.ok(pool.delay(leaseB.id) > 0);
  assert.equal(pool.entries.get(leaseA.id).enabled, true);
  assert.equal(pool.entries.get(leaseB.id).enabled, true);
  assert.equal(pool.entries.get(leaseC.id).enabled, false);
});

test('C3 + I4: duplicate cards keep healthiest/latest, healthy sibling still picked, dropped metrics cleaned', () => {
  const now = 1_700_000_000_000;
  const accounts = [
    makeAccount({ pin: 'codex/a', user: 'a@example.com' }),
    makeAccount({ pin: 'codex/b', user: 'b@example.com' }),
  ];
  const cards = [
    makeCard({ user: 'a@example.com', readAt: now - 10_000, error: 'boom' }),
    makeCard({ user: 'a@example.com', readAt: now - 10_000, short: 12 }),
    makeCard({ user: 'b@example.com', readAt: now - 60_000, error: 'timeout' }),
  ];
  const deduped = deduplicateCodexCards(cards);
  assert.equal(deduped.size, 2);
  assert.equal(deduped.get('a@example.com').error, '');

  const snap = snapshot(accounts, cards, now);
  const aEntry = snap.find(x => x.user === 'a@example.com');
  assert.equal(aEntry.reason, '');
  assert.equal(aEntry.short, 12);

  const pool = new Pool({ now: () => now });
  pool.replace(accounts, [
    makeCard({ user: 'a@example.com', readAt: now - 10_000, short: 10 }),
    makeCard({ user: 'b@example.com', readAt: now - 40 * 60_000, short: 10 }),
  ]);
  const picked = pool.pick({ model: 'codex/gpt-6.3-astra' });
  assert.equal(picked.user, 'a@example.com');
  pool.release(picked, { status: 200 });

  // I4: remove b@example.com and verify metrics GC
  pool.replace([accounts[0]], [makeCard({ user: 'a@example.com', readAt: now })]);
  assert.equal(pool.metrics.size, 1);
  assert.equal(pool.metrics.has(idOf('codex/b')), false);
});

test('C1: computeRestAccountProxies isolates rest users, preserves custom proxies, and releases stale blackholes', () => {
  const existing = {
    'custom@example.com': 'http://127.0.0.1:7891',
    'released@example.com': REST_BLACKHOLE_PROXY,
    'keep-rest@example.com': REST_BLACKHOLE_PROXY,
  };
  const { next, changed, isolatedUsers } = computeRestAccountProxies(
    existing,
    ['New-Rest@Example.com', 'keep-rest@example.com', 'custom@example.com'],
    REST_BLACKHOLE_PROXY,
  );
  assert.equal(changed, true);
  assert.equal(next['custom@example.com'], 'http://127.0.0.1:7891');
  assert.equal(next['released@example.com'], undefined);
  assert.equal(next['keep-rest@example.com'], REST_BLACKHOLE_PROXY);
  assert.equal(next['new-rest@example.com'], REST_BLACKHOLE_PROXY);
  assert.deepEqual(isolatedUsers, ['keep-rest@example.com', 'new-rest@example.com']);

  const second = computeRestAccountProxies(next, ['New-Rest@Example.com', 'keep-rest@example.com', 'custom@example.com']);
  assert.equal(second.changed, false);
});

test('C1: syncMagpieRestProxies posts full preserved codex object with accountProxies', async () => {
  const dir = makeTempDir();
  try {
    writeFileSync(join(dir, 'web-page.json'), JSON.stringify({ key: 'local-test-key' }));
    writeFileSync(join(dir, 'providers.json'), JSON.stringify({
      providers: [
        { id: 'other', proxy: 'direct' },
        {
          id: 'codex',
          routing: 'order',
          sink: true,
          proxy: 'http://127.0.0.1:9',
          models: ['gpt-6.3-astra'],
          edited: '2026-12-20T00:00:00Z',
        },
      ],
    }));
    const calls = [];
    const mockFetch = async (url, opts) => {
      calls.push({ url, method: opts?.method || 'GET', body: opts?.body ? JSON.parse(opts.body) : null });
      if (url.includes('/?k=')) {
        return {
          ok: true,
          headers: { getSetCookie: () => ['magpie_sess=abc123; Path=/; HttpOnly'] },
        };
      }
      return { ok: true, headers: { getSetCookie: () => [] } };
    };
    const res = await syncMagpieRestProxies(['RestA@Example.com · Team'], {
      configDir: dir,
      webPort: 3430,
      fetchImpl: mockFetch,
    });
    assert.equal(res.changed, true);
    assert.equal(calls.length, 2);
    assert.equal(calls[1].url, 'http://127.0.0.1:3430/api/provider/save');
    assert.equal(calls[1].body.id, 'codex');
    assert.equal(calls[1].body.routing, 'order');
    assert.equal(calls[1].body.proxy, 'http://127.0.0.1:9');
    assert.equal(calls[1].body.edited, undefined);
    assert.deepEqual(calls[1].body.accountProxies, { 'resta@example.com · team': 'http://127.0.0.1:9' });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('C1 + I1 + I6: /stats exposes isolation failures, clears quotaErrors on sync failure, and release orders proxy before enable', async () => {
  const dir = makeTempDir();
  const restFile = join(dir, 'rest.json');
  const jobsDir = join(dir, 'jobs');
  let failSync = false;
  let mockNow = Date.now();
  const restAccPin = 'codex/rest1';
  const restAccId = idOf(restAccPin);
  const restAccUser = 'rest1@example.com · Team';
  const activeErrPin = 'codex/active-err';
  const activeErrUser = 'active-err@example.com · Team';
  const order = [];

  const mockUpstream = http.createServer((req, res) => {
    if (failSync) {
      res.writeHead(500);
      return res.end('down');
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url.startsWith('/v1/magpie/accounts')) {
      return res.end(JSON.stringify({
        data: [
          makeAccount({ pin: restAccPin, user: restAccUser, on: true }),
          makeAccount({ pin: activeErrPin, user: activeErrUser, on: true }),
        ],
      }));
    }
    if (req.url.startsWith('/v1/magpie/quotas/cards')) {
      // Resting account error -> restBlockedQuotaCount=1; duplicate error cards for active user -> quotaErrors=1
      return res.end(JSON.stringify({
        data: [
          makeCard({ user: restAccUser, readAt: mockNow, error: 'blocked by 127.0.0.1:9' }),
          makeCard({ user: activeErrUser, readAt: mockNow, error: 'err1' }),
          makeCard({ user: activeErrUser, readAt: mockNow - 1000, error: 'err2' }),
        ],
      }));
    }
    res.end(JSON.stringify({ data: [] }));
  });
  await new Promise(resolve => mockUpstream.listen(0, '127.0.0.1', resolve));
  const upPort = mockUpstream.address().port;

  const rest = new RestRegistry({ file: restFile, jobs: jobsDir, now: () => mockNow, restMs: 1000 });
  rest.mark(restAccId, restAccUser, { prediction: 'gpt-5.6-luna', usedOutputs: 3, probability: 0.99 }, mockNow - 5000);
  // Reset restSince so first enforce marks it active (<1000ms elapsed)
  rest.records.get(restAccId).restSince = new Date(mockNow).toISOString();

  const { server, sync } = createRelay({
    port: upPort,
    interval: 60_000,
    restInterval: 60_000,
    rest,
    disableAccount: async () => { throw Object.assign(new Error('auth'), { code: 'magpie_web_auth_failed' }); },
    enableAccount: async () => { order.push('enable'); },
    syncRestProxies: async users => {
      order.push({ sync: users });
      if (users.length > 0) throw Object.assign(new Error('proxy'), { code: 'magpie_proxy_sync_failed' });
    },
  });

  try {
    assert.equal(Number.isInteger(RELAY_PORT), true);
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const relayPort = server.address().port;
    await sync();
    await new Promise(r => setTimeout(r, 30));

    const stats1 = await (await fetch(`http://127.0.0.1:${relayPort}/stats`)).json();
    assert.equal(stats1.quotaErrors, 1);
    assert.equal(stats1.restBlockedQuotaCount, 1);
    assert.equal(stats1.restIsolated, false);
    assert.equal(stats1.restProxySyncError, 'magpie_proxy_sync_failed');
    assert.equal(stats1.restIsolationErrors.length, 1);
    assert.equal(stats1.restIsolationErrors[0].code, 'magpie_web_auth_failed');

    // Sync failure resets quotaErrors to null and restBlockedQuotaCount to 0 instead of stale values
    failSync = true;
    await sync();
    const stats2 = await (await fetch(`http://127.0.0.1:${relayPort}/stats`)).json();
    assert.equal(stats2.quotaErrors, null);
    assert.equal(stats2.restBlockedQuotaCount, 0);

    // Advance past rest duration and test /rest/release ordering: proxy sync BEFORE enable
    failSync = false;
    rest.records.get(restAccId).restSince = new Date(mockNow - 5000).toISOString();
    order.length = 0;
    const relRes = await fetch(`http://127.0.0.1:${relayPort}/rest/release`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-confirm-release': '1',
      },
      body: JSON.stringify({ id: restAccId }),
    });
    assert.equal(relRes.status, 200);
    assert.deepEqual(order.slice(0, 2), [{ sync: [] }, 'enable']);
  } finally {
    server.close();
    mockUpstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Phase2-A: single forced-on resting account is isolated via accountProxies without spamming disableAccount', async () => {
  const dir = makeTempDir();
  const restFile = join(dir, 'rest.json');
  const jobsDir = join(dir, 'jobs');
  const autoFile = join(dir, 'auto-test.json');
  const now = Date.now();
  const pin = 'codex/last-on';
  const id = idOf(pin);
  const user = 'last@example.com · Team';
  let disableCalls = 0;

  const mockUpstream = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url.startsWith('/v1/magpie/accounts')) {
      return res.end(JSON.stringify({ data: [makeAccount({ pin, user, on: true })] }));
    }
    if (req.url.startsWith('/v1/magpie/quotas/cards')) {
      return res.end(JSON.stringify({ data: [makeCard({ user, readAt: now })] }));
    }
    res.end(JSON.stringify({ data: [] }));
  });
  await new Promise(resolve => mockUpstream.listen(0, '127.0.0.1', resolve));
  const upPort = mockUpstream.address().port;

  const rest = new RestRegistry({ file: restFile, jobs: jobsDir, now: () => now });
  rest.mark(id, user, { prediction: 'gpt-5.6-luna', usedOutputs: 3, probability: 0.99 }, now);

  const { server, sync } = createRelay({
    port: upPort,
    interval: 60_000,
    restInterval: 60_000,
    autoTestTickMs: 60_000,
    autoTestEnabled: false,
    autoTestFile: autoFile,
    rest,
    nowImpl: () => now,
    disableAccount: async () => { disableCalls++; throw new Error('cannot_disable_last'); },
    syncRestProxies: async users => ({ changed: true, isolatedUsers: users.map(u => u.toLowerCase()) }),
  });

  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const relayPort = server.address().port;
    await sync();
    await new Promise(r => setTimeout(r, 30));
    // Second sync: enabledCount===1 and user is already in isolatedProxyUsers -> disableAccount NOT called again
    const beforeSecond = disableCalls;
    await sync();
    await new Promise(r => setTimeout(r, 30));
    assert.equal(disableCalls, beforeSecond);
    const stats = await (await fetch(`http://127.0.0.1:${relayPort}/stats`)).json();
    assert.equal(stats.restIsolated, true);
    assert.equal(stats.restIsolationErrors.length, 0);
    assert.equal(stats.rest[0].proxyIsolated, true);
    assert.equal(stats.accounts[0].state, 'off');
  } finally {
    server.close();
    mockUpstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Phase2-B: isStrongPartialLuna & POST /rest/mark with atomic rollback on proxy failure', async () => {
  assert.equal(isStrongPartialLuna({ prediction: 'gpt-5.6-luna', usedOutputs: 2, rankingScore: 4.217, astraScore: 0.321 }), true);
  assert.equal(isStrongPartialLuna({ prediction: 'gpt-5.6-luna', usedOutputs: 1, rankingScore: 4.5, astraScore: 0.2 }), false);
  assert.equal(isStrongPartialLuna({ prediction: 'gpt-5.6-luna', usedOutputs: 2, rankingScore: 2.5, astraScore: 0.2 }), false);
  assert.equal(isStrongPartialLuna({ prediction: 'gpt-5.6-luna', usedOutputs: 2, rankingScore: 4.0, astraScore: 2.5 }), false);
  assert.equal(isStrongPartialLuna({ prediction: 'gpt-6.3-astra', usedOutputs: 3, rankingScore: 5.0, astraScore: 5.0 }), false);

  const dir = makeTempDir();
  const restFile = join(dir, 'rest.json');
  const jobsDir = join(dir, 'jobs');
  const autoFile = join(dir, 'auto-test.json');
  const now = Date.now();
  const pin = 'codex/manual-rest';
  const id = idOf(pin);
  const user = 'manual@example.com · Team';
  let failProxy = true;
  const synced = [];

  const mockUpstream = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url.startsWith('/v1/magpie/accounts')) {
      return res.end(JSON.stringify({ data: [makeAccount({ pin, user, on: true })] }));
    }
    if (req.url.startsWith('/v1/magpie/quotas/cards')) {
      return res.end(JSON.stringify({ data: [makeCard({ user, readAt: now })] }));
    }
    res.end(JSON.stringify({ data: [] }));
  });
  await new Promise(resolve => mockUpstream.listen(0, '127.0.0.1', resolve));
  const upPort = mockUpstream.address().port;

  const rest = new RestRegistry({ file: restFile, jobs: jobsDir, now: () => now });
  const { server, sync } = createRelay({
    port: upPort,
    interval: 60_000,
    restInterval: 60_000,
    autoTestTickMs: 60_000,
    autoTestEnabled: false,
    autoTestFile: autoFile,
    rest,
    nowImpl: () => now,
    disableAccount: async () => {},
    syncRestProxies: async users => {
      if (failProxy) throw Object.assign(new Error('sync_down'), { code: 'magpie_proxy_sync_failed' });
      synced.push(users);
      return { changed: true, isolatedUsers: users.map(u => u.toLowerCase()) };
    },
  });

  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const relayPort = server.address().port;
    await sync();

    // 1. Proxy sync failure rolls back rest mark atomically
    const failRes = await fetch(`http://127.0.0.1:${relayPort}/rest/mark`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-confirm-rest': '1' },
      body: JSON.stringify({ id }),
    });
    assert.equal(failRes.status, 503);
    assert.equal(rest.get(id), null);

    // 2. Proxy sync success marks rest + isolates proxy + marks pool off
    failProxy = false;
    const okRes = await fetch(`http://127.0.0.1:${relayPort}/rest/mark`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-confirm-rest': '1' },
      body: JSON.stringify({ id }),
    });
    assert.equal(okRes.status, 200);
    assert.ok(rest.get(id));
    assert.deepEqual(synced, [[user]]);
    const stats = await (await fetch(`http://127.0.0.1:${relayPort}/stats`)).json();
    assert.equal(stats.restIsolated, true);
    assert.equal(stats.accounts[0].state, 'off');
  } finally {
    server.close();
    mockUpstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Phase2-C: auto luna test strictly skips resting/expired-rest/off accounts and honors serial/cooldown/toggle', async () => {
  const dir = makeTempDir();
  const restFile = join(dir, 'rest.json');
  const jobsDir = join(dir, 'jobs');
  const autoFile = join(dir, 'auto-test.json');
  let mockNow = 1_700_000_000_000;

  const pinRestExpired = 'codex/rest-expired';
  const userRestExpired = 'rest-expired@example.com · Team';
  const pinOff = 'codex/magpie-off';
  const userOff = 'off@example.com · Team';
  const pinReady = 'codex/ready-active';
  const userReady = 'ready@example.com · Team';

  const mockUpstream = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url.startsWith('/v1/magpie/accounts')) {
      return res.end(JSON.stringify({
        data: [
          makeAccount({ pin: pinRestExpired, user: userRestExpired, on: true }),
          makeAccount({ pin: pinOff, user: userOff, on: false }),
          makeAccount({ pin: pinReady, user: userReady, on: true }),
        ],
      }));
    }
    if (req.url.startsWith('/v1/magpie/quotas/cards')) {
      return res.end(JSON.stringify({
        data: [
          makeCard({ user: userRestExpired, readAt: mockNow }),
          makeCard({ user: userOff, readAt: mockNow }),
          makeCard({ user: userReady, readAt: mockNow }),
        ],
      }));
    }
    res.end(JSON.stringify({ data: [] }));
  });
  await new Promise(resolve => mockUpstream.listen(0, '127.0.0.1', resolve));
  const upPort = mockUpstream.address().port;

  const rest = new RestRegistry({ file: restFile, jobs: jobsDir, now: () => mockNow, restMs: 48 * 3600_000 });
  rest.mark(idOf(pinRestExpired), userRestExpired, { prediction: 'gpt-5.6-luna', usedOutputs: 3 }, mockNow - rest.restMs);

  const started = [];
  const pool = new Pool({ now: () => mockNow });
  const { server, sync, pickAutoLunaCandidate, maybeRunAutoLunaTest, getTests } = createRelay({
    port: upPort,
    pool,
    interval: 60_000,
    restInterval: 60_000,
    autoTestTickMs: 60_000,
    autoTestEnabled: true,
    autoTestIntervalMs: 6 * 3600_000,
    autoTestFailCooldownMs: 30 * 60_000,
    autoTestFile: autoFile,
    rest,
    nowImpl: () => mockNow,
    disableAccount: async () => {},
    syncRestProxies: async users => ({ changed: true, isolatedUsers: users.map(u => u.toLowerCase()) }),
    startTestImpl: async (id, opts) => {
      started.push({ id, opts });
      const rec = {
        id, user: userReady, email: 'ready@example.com', jobId: 'job-' + started.length,
        state: 'running', auto: true, startedAt: new Date(mockNow).toISOString(), finishedAt: null,
      };
      getTests().unshift(rec);
      return rec;
    },
  });

  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const relayPort = server.address().port;
    await sync();
    await new Promise(r => setTimeout(r, 30));

    const expired = (await (await fetch(`http://127.0.0.1:${relayPort}/stats`)).json()).rest;
    assert.equal(expired.length, 1);
    assert.equal(expired[0].id, idOf(pinRestExpired));
    assert.equal(expired[0].remainingMs, 0);
    assert.equal(expired[0].canRelease, true);
    assert.equal(expired[0].missingSince, null);
    const cand = pickAutoLunaCandidate(mockNow);
    assert.equal(cand?.id, idOf(pinReady));

    await maybeRunAutoLunaTest(mockNow);
    assert.equal(started.length, 1);
    assert.equal(started[0].id, idOf(pinReady));
    assert.equal(started[0].opts.auto, true);

    // While running, serial lock prevents launching another test
    await maybeRunAutoLunaTest(mockNow + 1000);
    assert.equal(started.length, 1);

    // Complete test -> 6h cooldown blocks re-test
    getTests()[0].state = 'completed';
    getTests()[0].finishedAt = new Date(mockNow).toISOString();
    assert.equal(pickAutoLunaCandidate(mockNow + 5 * 3600_000), null);
    assert.equal(pickAutoLunaCandidate(mockNow + 6 * 3600_000)?.id, idOf(pinReady));

    // Failed test -> 30m backoff
    getTests()[0].state = 'failed';
    getTests()[0].finishedAt = new Date(mockNow).toISOString();
    assert.equal(pickAutoLunaCandidate(mockNow + 15 * 60_000), null);
    assert.equal(pickAutoLunaCandidate(mockNow + 31 * 60_000)?.id, idOf(pinReady));

    // Toggle off via POST /test/auto -> never triggers even past cooldown
    const offRes = await fetch(`http://127.0.0.1:${relayPort}/test/auto`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-confirm-test': '1' },
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(offRes.status, 200);
    assert.equal(pickAutoLunaCandidate(mockNow + 10 * 3600_000), null);
  } finally {
    server.close();
    mockUpstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
});


test('Phase3: newly joined active account triggers immediate fingerprint test on sync, waits until ready, and skips resting new accounts', async () => {
  const dir = makeTempDir();
  const restFile = join(dir, 'rest.json');
  const jobsDir = join(dir, 'jobs');
  const autoFile = join(dir, 'auto-test.json');
  let mockNow = 1_700_000_000_000;

  const pinA = 'codex/existing-a';
  const userA = 'existing-a@example.com · Team';
  const pinB = 'codex/new-b';
  const userB = 'new-b@example.com · Team';
  const pinC = 'codex/new-rest-c';
  const userC = 'new-rest-c@example.com · Team';

  let step = 1;
  const mockUpstream = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url.startsWith('/v1/magpie/accounts')) {
      if (step === 1) {
        return res.end(JSON.stringify({ data: [makeAccount({ pin: pinA, user: userA, on: true })] }));
      }
      return res.end(JSON.stringify({
        data: [
          makeAccount({ pin: pinA, user: userA, on: true }),
          makeAccount({ pin: pinB, user: userB, on: true }),
          makeAccount({ pin: pinC, user: userC, on: true }),
        ],
      }));
    }
    if (req.url.startsWith('/v1/magpie/quotas/cards')) {
      if (step === 1) {
        return res.end(JSON.stringify({ data: [makeCard({ user: userA, readAt: mockNow })] }));
      }
      if (step === 2) {
        // B has no quota card yet (unknown), C is in rest
        return res.end(JSON.stringify({
          data: [
            makeCard({ user: userA, readAt: mockNow }),
            makeCard({ user: userC, readAt: mockNow }),
          ],
        }));
      }
      // Step 3: B finally gets a healthy quota card -> becomes ready -> triggers immediately!
      return res.end(JSON.stringify({
        data: [
          makeCard({ user: userA, readAt: mockNow }),
          makeCard({ user: userB, readAt: mockNow }),
          makeCard({ user: userC, readAt: mockNow }),
        ],
      }));
    }
    res.end(JSON.stringify({ data: [] }));
  });
  await new Promise(resolve => mockUpstream.listen(0, '127.0.0.1', resolve));
  const upPort = mockUpstream.address().port;

  const rest = new RestRegistry({ file: restFile, jobs: jobsDir, now: () => mockNow });
  rest.mark(idOf(pinC), userC, { prediction: 'gpt-5.6-luna', usedOutputs: 3, probability: 0.99 }, mockNow);

  const started = [];
  const pool = new Pool({ now: () => mockNow });
  const { server, sync, getTests } = createRelay({
    port: upPort,
    pool,
    interval: 60_000,
    restInterval: 60_000,
    autoTestTickMs: 60_000,
    autoTestEnabled: true,
    autoTestFile: autoFile,
    rest,
    nowImpl: () => mockNow,
    disableAccount: async () => {},
    syncRestProxies: async users => ({ changed: true, isolatedUsers: users.map(u => u.toLowerCase()) }),
    startTestImpl: async (id, opts) => {
      started.push({ id, opts });
      const rec = {
        id, user: userB, email: 'new-b@example.com', jobId: 'job-new-' + started.length,
        state: 'running', auto: true, startedAt: new Date(mockNow).toISOString(), finishedAt: null,
      };
      getTests().unshift(rec);
      return rec;
    },
  });

  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const relayPort = server.address().port;

    // Sync 1: existing A is baseline (not flagged as newly joined)
    await sync();
    await new Promise(r => setTimeout(r, 20));
    assert.equal(started.length, 0);

    // Sync 2: B joins without quota card (unknown), C joins already in rest (blocked)
    step = 2;
    await sync();
    await new Promise(r => setTimeout(r, 20));
    assert.equal(started.length, 0);
    const statsMid = await (await fetch(`http://127.0.0.1:${relayPort}/stats`)).json();
    assert.equal(statsMid.autoTest.pendingNewCount, 1);

    // Sync 3: B becomes ready -> immediately triggers auto test (cuts ahead of A, never touches resting C)
    step = 3;
    await sync();
    await new Promise(r => setTimeout(r, 30));
    assert.equal(started.length, 1);
    assert.equal(started[0].id, idOf(pinB));
    assert.equal(started[0].opts.auto, true);
    const statsAfter = await (await fetch(`http://127.0.0.1:${relayPort}/stats`)).json();
    assert.equal(statsAfter.autoTest.pendingNewCount, 0);
  } finally {
    server.close();
    mockUpstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Phase4: 30m default interval, non-AND top-model verdict, and 3x continuation on failed samples', async () => {
  // 1. Any single valid sample can serve as reference (non-AND)
  assert.deepEqual(
    decideRoundTopModel([
      { prediction: 'gpt-5.6-luna', usedOutputs: 1 },
      { prediction: null, usedOutputs: 0 },
      { prediction: null, usedOutputs: 0 },
    ]),
    { decided: true, winner: 'gpt-5.6-luna', counts: { 'gpt-5.6-luna': 1 }, validRuns: 1, isLuna: true }
  );
  // 2. 3-run top-model majority ignores scores
  assert.equal(
    decideRoundTopModel([
      { prediction: 'gpt-5.6-luna', usedOutputs: 2 },
      { prediction: 'gpt-6.3-astra', usedOutputs: 1 },
      { prediction: 'gpt-5.6-luna', usedOutputs: 2 },
    ]).isLuna,
    true
  );
  assert.equal(
    decideRoundTopModel([
      { prediction: 'gpt-6.3-astra', usedOutputs: 1 },
      { prediction: 'gpt-6.3-astra', usedOutputs: 2 },
      { prediction: 'gpt-5.6-luna', usedOutputs: 2 },
    ]).isLuna,
    false
  );

  const dir = makeTempDir();
  const restFile = join(dir, 'rest.json');
  const jobsDir = join(dir, 'jobs');
  const autoFile = join(dir, 'auto-test.json');
  let mockNow = 1_700_000_000_000;
  const pin = 'codex/cont-a';
  const user = 'cont-a@example.com · Team';
  const id = idOf(pin);

  const mockUpstream = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url.startsWith('/v1/magpie/accounts')) {
      return res.end(JSON.stringify({ data: [makeAccount({ pin, user, on: true })] }));
    }
    if (req.url.startsWith('/v1/magpie/quotas/cards')) {
      return res.end(JSON.stringify({ data: [makeCard({ user, readAt: mockNow })] }));
    }
    res.end(JSON.stringify({ data: [] }));
  });
  await new Promise(resolve => mockUpstream.listen(0, '127.0.0.1', resolve));
  const upPort = mockUpstream.address().port;

  const rest = new RestRegistry({ file: restFile, jobs: jobsDir, now: () => mockNow });
  const pool = new Pool({ now: () => mockNow });
  const synced = [];
  const autoStarted = [];
  const { server, sync, handleCompletedTest, pickAutoLunaCandidate } = createRelay({
    port: upPort,
    pool,
    interval: 60_000,
    restInterval: 60_000,
    autoTestTickMs: 60_000,
    continuationDelayMs: 60_000,
    autoTestEnabled: true,
    autoTestFile: autoFile,
    rest,
    nowImpl: () => mockNow,
    disableAccount: async () => {},
    syncRestProxies: async users => {
      synced.push(users);
      return { changed: true, isolatedUsers: users.map(u => u.toLowerCase()) };
    },
    startTestImpl: async (tid, opts) => {
      autoStarted.push({ id: tid, opts });
      return { id: tid, state: 'running' };
    },
  });

  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const relayPort = server.address().port;
    await sync();

    const stats0 = await (await fetch(`http://127.0.0.1:${relayPort}/stats`)).json();
    assert.equal(stats0.autoTest.intervalMs, 30 * 60_000);

    // Attempt 1: partial fail (2/3, top=luna) -> queues continuation 1/3, NOT rested yet
    const t1 = { id, user, jobId: 'j1', state: 'failed', prediction: 'gpt-5.6-luna', usedOutputs: 2, truncatedSamples: 1, probability: null };
    await handleCompletedTest(t1, mockNow);
    assert.equal(rest.get(id), null);
    assert.deepEqual(t1.continuation, { attempt: 1, maxAttempts: 3, pending: true });
    assert.equal(pickAutoLunaCandidate(mockNow + 61_000)?.id, id);

    // Attempt 2: partial fail (1/3, top=astra) -> queues continuation 2/3, NOT rested yet
    const t2 = { id, user, jobId: 'j2', state: 'failed', prediction: 'gpt-6.3-astra', usedOutputs: 1, truncatedSamples: 2, probability: null };
    await handleCompletedTest(t2, mockNow + 65_000);
    assert.equal(rest.get(id), null);
    assert.deepEqual(t2.continuation, { attempt: 2, maxAttempts: 3, pending: true });

    // Attempt 3: partial fail (2/3, top=luna) -> 3 runs done, majority top=gpt-5.6-luna -> isolate!
    const t3 = { id, user, jobId: 'j3', state: 'failed', prediction: 'gpt-5.6-luna', usedOutputs: 2, truncatedSamples: 1, probability: null };
    await handleCompletedTest(t3, mockNow + 130_000);
    await new Promise(r => setTimeout(r, 30));
    assert.equal(t3.roundVerdict.winner, 'gpt-5.6-luna');
    assert.equal(t3.roundVerdict.isLuna, true);
    assert.ok(rest.get(id));
    assert.deepEqual(synced, [[user]]);
    assert.equal(pickAutoLunaCandidate(mockNow + 10 * 3600_000), null);
  } finally {
    server.close();
    mockUpstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Phase5: rest lifecycle — returning before/after 48h, force release, remove zombie, cleared-job guard, and 48h missing auto-prune', async () => {
  const dir = makeTempDir();
  const restFile = join(dir, 'rest.json');
  const jobsDir = join(dir, 'jobs');
  const autoFile = join(dir, 'auto-test.json');
  mkdirSync(jobsDir, { recursive: true });
  const restMs = 48 * 3600_000;
  let mockNow = 1_700_000_000_000;

  const pinRet = 'codex/returning';
  const userRet = 'returning@example.com · Team';
  const idRet = idOf(pinRet);

  const pinForce = 'codex/force-me';
  const userForce = 'force@example.com · Team';
  const idForce = idOf(pinForce);

  const pinZombie = 'codex/zombie';
  const userZombie = 'zombie@example.com · Team';
  const idZombie = idOf(pinZombie);

  // Old Luna jobs on disk for all 3 accounts
  const oldIso = new Date(mockNow - 2 * 3600_000).toISOString();
  const writeJob = (jobId, user, createdAt) => {
    writeFixture(join(jobsDir, `${jobId}.json`), {
      id: jobId,
      createdAt,
      results: [{
        state: 'completed',
        target: { model: 'codex/gpt-6.3-astra', account: user },
        analysis: { prediction: 'gpt-5.6-luna', used_outputs: 3, probability: 0.99 },
        samples: [{ state: 'completed' }, { state: 'completed' }, { state: 'completed' }]
      }]
    });
  };
  writeJob('job-old-ret', userRet, oldIso);
  writeJob('job-old-force', userForce, oldIso);
  writeJob('job-old-zombie', userZombie, oldIso);

  let accountsNow = [
    makeAccount({ pin: pinForce, user: userForce, on: false }),
  ];
  let cardsNow = [
    makeCard({ user: userForce, readAt: mockNow }),
  ];
  const syncCalls = [];
  const enabledCalls = [];
  const disabledCalls = [];
  const autoStarted = [];

  const mockUpstream = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url.startsWith('/v1/magpie/accounts')) {
      return res.end(JSON.stringify({ data: accountsNow }));
    }
    if (req.url.startsWith('/v1/magpie/quotas/cards')) {
      return res.end(JSON.stringify({ data: cardsNow }));
    }
    res.end(JSON.stringify({ data: [] }));
  });
  await new Promise(resolve => mockUpstream.listen(0, '127.0.0.1', resolve));
  const upPort = mockUpstream.address().port;

  const rest = new RestRegistry({ file: restFile, jobs: jobsDir, now: () => mockNow, restMs });
  rest.mark(idRet, userRet, { prediction: 'gpt-5.6-luna', usedOutputs: 3, probability: 0.99, job: 'job-old-ret' }, mockNow - 10 * 3600_000);
  rest.mark(idForce, userForce, { prediction: 'gpt-5.6-luna', usedOutputs: 3, probability: 0.99, job: 'job-old-force' }, mockNow - 10 * 3600_000);
  rest.mark(idZombie, userZombie, { prediction: 'gpt-5.6-luna', usedOutputs: 3, probability: 0.99, job: 'job-old-zombie' }, mockNow - 10 * 3600_000);

  const pool = new Pool({ now: () => mockNow });
  const { server, sync, enforceRest, handleCompletedTest, pickAutoLunaCandidate, getTests } = createRelay({
    port: upPort,
    pool,
    interval: 60_000,
    restInterval: 60_000,
    autoTestTickMs: 60_000,
    autoTestEnabled: true,
    autoTestFile: autoFile,
    rest,
    nowImpl: () => mockNow,
    disableAccount: async a => { disabledCalls.push(a.user); },
    enableAccount: async a => {
      enabledCalls.push(a.user);
      const found = accountsNow.find(x => x.user === a.user);
      if (found) found.on = true;
    },
    syncRestProxies: async users => {
      syncCalls.push([...users].sort());
      if (failUnlock && !users.includes(userRet)) throw new Error('unlock_failed');
      return { changed: true, isolatedUsers: users.map(u => u.toLowerCase()) };
    },
    startTestImpl: async (id, opts) => {
      autoStarted.push({ id, opts });
      const rec = {
        id, user: userRet, email: 'returning@example.com', jobId: 'auto-' + autoStarted.length,
        state: 'running', auto: true, startedAt: new Date(mockNow).toISOString(), finishedAt: null,
      };
      getTests().unshift(rec);
      return rec;
    },
  });

  let failUnlock = false;
  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const relayPort = server.address().port;

    // Initial sync: force present (off), ret & zombie absent -> missingSince set
    await sync();
    await new Promise(r => setTimeout(r, 30));
    assert.ok(rest.get(idRet).missingSince);
    assert.ok(rest.get(idZombie).missingSince);
    assert.equal(rest.get(idForce).missingSince, undefined);

    // 1. POST /rest/remove rejects present account (409 account_still_present)
    const rmPresent = await fetch(`http://127.0.0.1:${relayPort}/rest/remove`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-confirm-rest': '1' },
      body: JSON.stringify({ id: idForce }),
    });
    assert.equal(rmPresent.status, 409);
    assert.equal((await rmPresent.json()).error.code, 'account_still_present');

    // 2. Normal release before 48h blocked (409 rest_not_ready)
    const relBlocked = await fetch(`http://127.0.0.1:${relayPort}/rest/release`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-confirm-release': '1' },
      body: JSON.stringify({ id: idForce }),
    });
    assert.equal(relBlocked.status, 409);

    // 3. Force release overrides 48h, unlocks proxy before enable, records cleared (no resurrection on sync)
    syncCalls.length = 0;
    // Track via side effects: force release triggers syncRestProxies without userForce, then enableAccount
    const relForce = await fetch(`http://127.0.0.1:${relayPort}/rest/release`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-confirm-release': '1' },
      body: JSON.stringify({ id: idForce, force: true }),
    });
    assert.equal(relForce.status, 200);
    const relForceData = await relForce.json();
    assert.equal(relForceData.released, true);
    assert.equal(relForceData.forced, true);
    assert.equal(relForceData.retestQueued, true);
    assert.ok(enabledCalls.includes(userForce));
    assert.equal(rest.get(idForce), null);
    assert.equal(syncCalls[0].includes(userForce), false);
    await new Promise(r => setTimeout(r, 30));
    assert.equal(autoStarted.some(x => x.id === idForce), true);
    // Complete test so next auto checks aren't blocked by running lock
    for (const t of getTests()) t.state = 'completed';
    // Re-sync with old Luna job still on disk -> MUST NOT resurrect idForce!
    await sync();
    assert.equal(rest.get(idForce), null);
    // Confirm a NEWER Luna job DOES still re-trigger rest
    writeJob('job-newer-force', userForce, new Date(mockNow + 1000).toISOString());
    const reloaded = new RestRegistry({ file: restFile, jobs: jobsDir, now: () => mockNow + 2000, restMs });
    assert.equal(reloaded.isClearedDiagnosis(userForce, { job: 'job-old-force', createdAt: oldIso }), true);
    assert.equal(reloaded.isClearedDiagnosis(userForce, { job: 'job-newer-force', createdAt: new Date(mockNow + 1000).toISOString() }), false);
    rmSync(join(jobsDir, 'job-newer-force.json'));

    // 4. POST /rest/remove deletes absent zombie record, prunes blackhole proxy, and prevents resurrection
    syncCalls.length = 0;
    const rmZombie = await fetch(`http://127.0.0.1:${relayPort}/rest/remove`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-confirm-rest': '1' },
      body: JSON.stringify({ id: idZombie }),
    });
    assert.equal(rmZombie.status, 200);
    assert.equal(rest.get(idZombie), null);
    assert.equal(syncCalls[0].includes(userZombie), false);
    // Verify cleared persists on reload
    const reloaded2 = new RestRegistry({ file: restFile, jobs: jobsDir, now: () => mockNow, restMs });
    assert.equal(reloaded2.isClearedDiagnosis(userZombie, { job: 'job-old-zombie', createdAt: oldIso }), true);

    // 5. Returning account BEFORE 48h stays protected (disabled + NOT auto-tested)
    mockNow += 5 * 3600_000; // ret rest elapsed = 15h (< 48h)
    accountsNow = [
      makeAccount({ pin: pinForce, user: userForce, on: true }),
      makeAccount({ pin: pinRet, user: userRet, on: true }),
    ];
    cardsNow = [
      makeCard({ user: userForce, readAt: mockNow }),
      makeCard({ user: userRet, readAt: mockNow }),
    ];
    disabledCalls.length = 0;
    await sync();
    await new Promise(r => setTimeout(r, 30));
    assert.ok(rest.get(idRet));
    assert.equal(rest.get(idRet).missingSince, undefined); // cleared when back
    assert.ok(disabledCalls.includes(userRet));
    assert.equal(autoStarted.some(x => x.id === idRet), false);

    // Leave again. Crossing the threshold while continuously present cannot release a record.
    accountsNow = accountsNow.filter(a => a.pin !== pinRet);
    await sync();
    assert.ok(rest.get(idRet).missingSince);
    mockNow += 40 * 3600_000; // 55h since mark, 40h since departure
    accountsNow.push(makeAccount({ pin: pinRet, user: userRet }));
    for (const t of getTests()) t.state = 'completed';
    cardsNow = [
      makeCard({ user: userForce, readAt: mockNow }),
      makeCard({ user: userRet, readAt: mockNow }),
    ];
    syncCalls.length = 0;
    autoStarted.length = 0;
    failUnlock = true;
    await sync();
    assert.ok(rest.get(idRet)?.missingSince);
    assert.equal(rest.cleared.has(userRet.toLowerCase()), false);
    assert.equal(autoStarted.some(x => x.id === idRet), false);
    failUnlock = false;
    await sync();
    await new Promise(r => setTimeout(r, 30));
    assert.equal(rest.get(idRet), null);
    assert.equal(syncCalls.some(list => !list.includes(userRet)), true);
    assert.equal(autoStarted.some(x => x.id === idRet), true);
    assert.equal(pickAutoLunaCandidate(mockNow)?.id === idRet, false); // already started
    assert.equal(rest.cleared.get(userRet.toLowerCase()).job, 'job-old-ret');
    await handleCompletedTest({ id: idRet, user: userRet, jobId: 'delayed', startedAt: oldIso,
      state: 'completed', prediction: 'gpt-5.6-luna', usedOutputs: 3 });
    assert.equal(rest.get(idRet), null);

    // The independent rest timer must commit and enqueue a return even without a full sync first.
    for (const t of getTests()) t.state = 'completed';
    rest.mark(idForce, userForce, { job: 'job-old-force' }, mockNow - restMs);
    accountsNow = accountsNow.filter(a => a.pin !== pinForce);
    await enforceRest();
    assert.ok(rest.get(idForce).missingSince);
    accountsNow.push(makeAccount({ pin: pinForce, user: userForce }));
    autoStarted.length = 0;
    await enforceRest();
    assert.equal(rest.get(idForce), null);
    assert.equal(rest.cleared.get(userForce.toLowerCase()).job, 'job-old-force');
    assert.deepEqual(autoStarted.map(test => test.id), [idForce]);

    // 7. Missing account auto-prunes after 48h absent
    const pinGhost = 'codex/ghost-48h';
    const userGhost = 'ghost@example.com · Team';
    const idGhost = idOf(pinGhost);
    const ghostReg = new RestRegistry({ file: join(dir, 'ghost-rest.json'), jobs: jobsDir, now: () => mockNow, restMs });
    ghostReg.mark(idGhost, userGhost, { prediction: 'gpt-5.6-luna', usedOutputs: 3, job: 'j-ghost' }, mockNow);
    const r1 = ghostReg.enforce([], mockNow);
    assert.equal(r1.changed, true);
    assert.equal(r1.prunedMissing.length, 0);
    assert.ok(ghostReg.get(idGhost).missingSince);
    const r2 = ghostReg.enforce([], mockNow + restMs - 1000);
    assert.equal(r2.prunedMissing.length, 0);
    const r3 = ghostReg.enforce([], mockNow + restMs + 1000);
    assert.equal(r3.prunedMissing.length, 1);
    assert.equal(ghostReg.get(idGhost), null);
    assert.equal(r3.changed, true);
  } finally {
    server.close();
    mockUpstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

const restDuration = 48 * 3600_000;

async function withRestRelay(run) {
  const dir = makeTempDir();
  const now = 1_700_000_000_000;
  const account = makeAccount({ pin: 'codex/p0', user: 'P0@example.com · Team' });
  const id = idOf(account.pin);
  const key = account.user.toLowerCase();
  const rest = new RestRegistry({ file: join(dir, 'rest.json'), jobs: join(dir, 'jobs'), now: () => now, restMs: restDuration });
  const state = { accounts: [account], proxies: {}, started: [], calls: [], now };
  const upstream = http.createServer((req, res) => {
    const data = req.url.startsWith('/v1/magpie/accounts') ? state.accounts :
      state.accounts.map(a => makeCard({ user: a.user, readAt: now }));
    res.end(JSON.stringify({ data }));
  });
  let relay;
  try {
    upstream.listen(0, '127.0.0.1');
    await once(upstream, 'listening');
    relay = createRelay({
      port: upstream.address().port, rest, pool: new Pool({ now: () => now }), nowImpl: () => now,
      interval: 60_000, restInterval: 60_000, autoTestTickMs: 60_000, autoTestEnabled: true,
      startTestImpl: async target => { state.started.push(target); },
      disableAccount: async () => {},
      enableAccount: async a => state.enable?.(a),
      syncRestProxies: async users => {
        state.calls.push([...users]);
        const result = computeRestAccountProxies(state.proxies, users);
        await state.beforeSave?.(users);
        state.proxies = result.next;
        return result;
      }
    });
    relay.server.listen(0, '127.0.0.1');
    await once(relay.server, 'listening');
    await relay.sync();
    const base = 'http://127.0.0.1:' + relay.server.address().port;
    const stats = async () => (await fetch(base + '/stats')).json();
    const post = (action, options = {}) => fetch(base + '/rest/' + action, {
      method: 'POST', headers: { 'content-type': 'application/json',
        [action === 'release' ? 'x-confirm-release' : 'x-confirm-rest']: '1' },
      body: JSON.stringify({ id, ...options }), signal: AbortSignal.timeout(5000)
    });
    await run({ ...relay, dir, account, id, key, state, post, stats });
  } finally {
    relay?.server.close();
    upstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

function holdFirstSave(state) {
  const entered = Promise.withResolvers();
  const resume = Promise.withResolvers();
  state.beforeSave = async () => {
    if (state.calls.length !== 1) return;
    entered.resolve();
    await resume.promise;
  };
  return { entered: entered.promise, resume: resume.resolve };
}

test('P0-1: slow manual mark immediately blocks allocation, even after a pool refresh', async () => {
  await withRestRelay(async ({ state, post, pool, account, id }) => {
    const gate = holdFirstSave(state);
    const marking = post('mark');
    try {
      await gate.entered;
      assert.equal(pool.entries.get(id).enabled, false);
      const acquire = () => pool.acquire({ model: 'codex/gpt-6.3-astra' }, new AbortController().signal);
      await assert.rejects(acquire(), { status: 503 });
      pool.replace([account], [makeCard({ user: account.user, readAt: state.now })]);
      await assert.rejects(acquire(), { status: 503 });
    } finally {
      gate.resume();
      assert.equal((await marking).status, 200);
    }
  });
});

test('P0-2: background save, dirty update and release serialize against current rest.json', async () => {
  await withRestRelay(async ({ rest, state, account, id, sync, server, post }) => {
    const gate = holdFirstSave(state);
    rest.mark(id, account.user, {});
    await sync();
    await gate.entered;
    const other = makeAccount({ pin: 'codex/p0-other', user: 'other@example.com · Plus', on: false });
    state.accounts.push(other);
    rest.mark(idOf(other.pin), other.user, {});
    await sync();
    const received = once(server, 'request');
    const release = post('release', { force: true, retest: false });
    try {
      await received;
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(state.calls.length, 1);
    } finally {
      gate.resume();
      assert.equal((await release).status, 200);
    }
    assert.ok(state.calls.some(users => users.includes(account.user) && users.includes(other.user)));
    const saved = JSON.parse(readFileSync(rest.file, 'utf8'));
    assert.deepEqual(saved.records.map(r => r.user), [other.user]);
    assert.deepEqual(state.proxies, { [other.user.toLowerCase()]: REST_BLACKHOLE_PROXY });
  });
});

test('P0-3: release compensates enable failure and exposes a failed compensation', async () => {
  await withRestRelay(async ({ state, post, rest, pool, key, id, stats }) => {
    assert.equal((await post('mark')).status, 200);
    state.enable = () => { throw new Error('enable_failed'); };
    for (const force of [true, false]) {
      if (!force) rest.get(id).restSince = new Date(state.now - restDuration).toISOString();
      const response = await post('release', { force });
      assert.equal(response.status, 503);
      assert.deepEqual(state.calls.slice(-2), [[], [rest.get(id).user]]);
      assert.equal(state.proxies[key], REST_BLACKHOLE_PROXY);
      assert.equal(pool.entries.get(id).enabled, false);
      assert.equal((await stats()).restIsolated, true);
    }
    state.beforeSave = users => { if (users.length) throw new Error('compensation_failed'); };
    assert.equal((await post('release')).status, 503);
    const report = await stats();
    assert.equal(report.restProxySyncError, 'compensation_failed');
    assert.equal(report.restIsolated, false);
    assert.equal(report.rest[0].proxyIsolated, false);
    assert.ok(rest.get(id));
    assert.equal(pool.state(pool.entries.get(id)), 'off');
  });
});

test('P0-4: a sole forced-on account stays rested and untested at 48h', async () => {
  await withRestRelay(async ({ state, account, rest, id, sync, stats, maybeRunAutoLunaTest }) => {
    rest.mark(id, account.user, {}, state.now - restDuration);
    await sync();
    await sync();
    await maybeRunAutoLunaTest();
    const report = await stats();
    assert.equal(report.rest.length, 1);
    assert.equal(report.rest[0].canRelease, true);
    assert.equal(report.rest[0].on, true);
    assert.equal(report.rest[0].proxyIsolated, true);
    assert.equal(report.accounts[0].state, 'off');
    assert.deepEqual(state.started, []);
  });
});

test('P0-5: Team to Plus with a new pin inherits rest only for a unique workspace', async () => {
  await withRestRelay(async ({ state, account, rest, id, sync, post, key, stats }) => {
    const plus = makeAccount({ pin: 'codex/plus', user: 'p0@example.com · Plus' });
    const plusId = idOf(plus.pin);
    const start = state.now - 10 * 3600_000;
    rest.mark(id, account.user, { job: 'old-team' }, start);
    state.accounts = [plus, account];
    await sync();
    assert.ok(rest.get(id));
    assert.equal(rest.get(plusId), null);
    assert.equal(rest.hasUser(plus.user), false);
    assert.equal((await stats()).accounts.find(a => a.id === plusId.slice(0, 6)).state, 'ready');
    state.accounts = [];
    await sync();
    assert.equal(rest.get(id).missingSince, undefined);
    await sync();
    assert.ok(rest.get(id).missingSince);
    state.accounts = [plus];
    await sync();
    const record = rest.get(plusId);
    assert.equal(rest.get(id), null);
    assert.equal(record.emailKey, 'p0@example.com');
    assert.equal(record.user, plus.user);
    assert.equal(rest.remaining(plusId), 38 * 3600_000);
    assert.equal(rest.hasUser(account.user), true);
    assert.equal((await stats()).rest[0].proxyIsolated, true);
    assert.deepEqual(state.proxies, { [plus.user.toLowerCase()]: REST_BLACKHOLE_PROXY });
    assert.equal(state.proxies[key], undefined);
    assert.equal((await post('release', { id: plusId, force: true, retest: false })).status, 200);
    assert.equal(rest.isClearedDiagnosis(account.user, { job: 'old-team' }), true);
    state.accounts = [plus, account];
    await sync();
    assert.equal(rest.isClearedDiagnosis(account.user, { job: 'old-team' }), false);
    assert.equal(rest.isClearedDiagnosis(plus.user, { job: 'old-team' }), true);
  });
});

test('P0-6: custom proxy survives manual mark and reports incomplete isolation', async () => {
  await withRestRelay(async ({ state, account, post, stats, key }) => {
    const custom = 'http://127.0.0.1:7891';
    state.proxies[key] = custom;
    const mixed = computeRestAccountProxies({ [account.user]: REST_BLACKHOLE_PROXY }, [account.user]);
    assert.equal(mixed.changed, true);
    assert.deepEqual(mixed.next, { [key]: REST_BLACKHOLE_PROXY });
    const duplicate = computeRestAccountProxies({ [key]: custom, [account.user]: REST_BLACKHOLE_PROXY }, [account.user]);
    assert.deepEqual(duplicate.next, { [key]: custom });
    assert.deepEqual(duplicate.unisolatedUsers, [key]);
    const computed = computeRestAccountProxies(state.proxies, [account.user]);
    assert.equal(computed.changed, false);
    assert.deepEqual(computed.unisolatedUsers, [key]);
    const response = await post('mark');
    assert.equal(response.status, 200);
    assert.equal((await response.json()).isolated, false);
    assert.equal(state.proxies[key], custom);
    const report = await stats();
    assert.deepEqual(report.restUnisolatedUsers, [key]);
    assert.equal(report.restIsolated, false);
    assert.equal(report.rest[0].proxyIsolated, false);
    assert.equal(report.accounts[0].state, 'off');
  });
});

test('P0-7: failed mark restores records, cleared keys and pool, persistence errors are visible', async () => {
  await withRestRelay(async ({ state, account, rest, pool, key, id, post, stats }) => {
    state.beforeSave = () => { throw new Error('save_failed'); };
    for (const existing of [false, true]) {
      if (existing) {
        rest.mark(id, account.user, { job: 'original' }, state.now - 1000);
        rest.mark(idOf('codex/peer'), 'peer@example.com · Team', { job: 'peer' }, state.now);
        pool.markOff(id);
      }
      rest.cleared.set(key, { at: new Date(state.now - 2000).toISOString(), job: 'team' });
      rest.cleared.set('p0@example.com', { at: new Date(state.now - 3000).toISOString(), job: 'mail' });
      rest.cleared.set('other@example.com', { at: new Date(state.now - 4000).toISOString(), job: 'other' });
      rest.persist();
      const original = readFileSync(rest.file, 'utf8');
      const before = JSON.parse(original);
      assert.equal((await post('mark')).status, 503);
      assert.deepEqual([...rest.records.values()], before.records);
      assert.deepEqual(Object.fromEntries(rest.cleared), before.cleared);
      assert.equal(readFileSync(rest.file, 'utf8'), original);
      assert.equal(pool.state(pool.entries.get(id)), existing ? 'off' : 'ready');
    }
    const file = rest.file;
    rest.file = join(file, 'invalid.json');
    assert.equal(rest.persist(), false);
    assert.ok(rest.lastPersistError);
    const report = await stats();
    assert.equal(report.restPersistError, rest.lastPersistError);
    assert.ok(report.persistenceError);
    rest.file = file;
    assert.equal(rest.persist(), true);
    assert.equal((await stats()).persistenceError, '');
  });
});

// Exercise the real fingerprint HTTP path with a local clock, isolated state and no external services.
async function withFingerprintRelay(run) {
  const dir = makeTempDir();
  const file = join(dir, 'continuations.json');
  const account = makeAccount({ pin: 'codex/p1', user: 'P1@example.com · Team' });
  const id = idOf(account.pin);
  const state = { accounts: [account], now: 1_700_000_000_000, posts: 0, job: { state: 'queued' } };
  const now = () => state.now;
  const upstream = http.createServer(async (req, res) => {
    req.resume();
    const send = data => res.end(JSON.stringify(data));
    if (req.url.startsWith('/v1/magpie/accounts')) return send({ data: state.accounts });
    if (req.url.startsWith('/v1/magpie/quotas/cards')) {
      return send({ data: state.cards ?? state.accounts.map(a => makeCard({ user: a.user, readAt: now() })) });
    }
    if (req.url === '/v1/responses' && state.forward) return state.forward(res, req);
    if (req.url === '/') {
      await state.beforeToken?.();
      return res.end('<script>window.__FINGERPRINT__={"token":"mock"}</script>');
    }
    if (req.method === 'POST' && req.url === '/api/jobs') {
      state.posts++;
      await state.beforeCreate?.();
      if (state.createReply) return state.createReply(res);
      if (state.reject) res.statusCode = 503;
      if (state.missingId) res.statusCode = 400;
      return send(state.missingId ? {} : { id: 'job-' + state.posts });
    }
    if (req.url.startsWith('/api/jobs/')) return send(state.job);
    res.writeHead(404).end();
  });
  let relay;
  async function restart() {
    if (relay) await new Promise(resolve => relay.server.close(resolve));
    const rest = new RestRegistry({ file: join(dir, 'rest.json'), jobs: join(dir, 'jobs'), now, restMs: restDuration });
    relay = createRelay({
      port: upstream.address().port, rest, nowImpl: now, pool: new Pool({ now }),
      autoTestEnabled: true, interval: 60_000, restInterval: 60_000, autoTestTickMs: 60_000,
      continuationDelayMs: 60_000, disableAccount: async () => {}, enableAccount: async () => {},
      syncRestProxies: async users => ({ isolatedUsers: users }),
      ...state.options
    });
    relay.server.listen(0, '127.0.0.1');
    await once(relay.server, 'listening');
    await relay.sync();
    return relay;
  }
  const request = (path, init) => fetch('http://127.0.0.1:' + relay.server.address().port + path,
    { ...init, signal: AbortSignal.timeout(5000) });
  const stats = async () => (await request('/stats')).json();
  const manual = () => request('/test/luna', {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-confirm-test': '1' },
    body: JSON.stringify({ id })
  });
  try {
    mkdirSync(join(dir, 'jobs'));
    upstream.listen(0, '127.0.0.1');
    await once(upstream, 'listening');
    const respond = audio => request('/v1/responses', {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer test' },
      body: JSON.stringify({ model: 'gpt-6.3-astra',
        input: audio ? [{ content: [{ type: 'input_audio', data: 'UklGRg==' }] }] : 'hello' })
    });
    await run({ state, account, id, file, dir, manual, stats, restart, respond });
  } finally {
    if (relay) await new Promise(resolve => relay.server.close(resolve));
    upstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test('P1-1: first scan counts normalized latest errors separately from all rest records', async () => {
  await withFingerprintRelay(async ({ state, account, dir, restart, stats }) => {
    const users = ['off', 'active', 'read', 'clean-rest', 'off-rest', 'tie'].map(s => s + '@example.com');
    for (const user of users) state.accounts.push(makeAccount({ pin: 'codex/' + user, user, on: !user.startsWith('off') }));
    const [off, active, read, clean, blocked, tie] = users;
    const card = (user, error = '', age = 0) => makeCard({ user, error, readAt: state.now - age });
    state.cards = [card(account.user.toUpperCase(), 'isolated'), card(off, 'off'), card(active, '', 100),
      card(' ACTIVE@example.com ', 'fresh'), card(active, '', 50), { ...card(read), readError: 'read' },
      card(clean), card(blocked, 'isolated'), card(tie), card(tie, 'same time')];
    writeFixture(join(dir, 'jobs', 'scan.json'), {
      id: 'scan', createdAt: new Date(state.now).toISOString(),
      results: [account.user, clean, blocked].map(user => ({
        state: 'completed', target: { model: 'gpt-6.3-astra', account: user },
        analysis: { prediction: 'gpt-5.6-luna', used_outputs: 3 }
      }))
    });
    await restart();
    const report = await stats();
    assert.equal(report.quotaErrors, 2);
    assert.equal(report.restBlockedQuotaCount, 2);
    assert.equal(report.restTotalCount, 3);
    assert.equal(deduplicateCodexCards(state.cards).get(active).error, 'fresh');
    assert.equal(deduplicateCodexCards(state.cards).get(tie).error, '');
  });
});

test('P1-2: manual and automatic dispatch share one POST and recheck eligibility after token lookup', async () => {
  await withFingerprintRelay(async ({ state, id, restart, manual, stats }) => {
    const relay = await restart();
    state.beforeToken = () => relay.pool.markOff(id);
    assert.equal(await relay.maybeRunAutoLunaTest(), null);
    assert.equal(state.posts, 0);
    assert.equal(relay.getTests().length, 0);
    await relay.sync();
    const entered = Promise.withResolvers();
    const resume = Promise.withResolvers();
    state.beforeCreate = () => { entered.resolve(); return resume.promise; };
    const automatic = relay.maybeRunAutoLunaTest();
    try {
      await Promise.race([entered.promise, automatic.then(() => assert.fail('POST was skipped'))]);
      assert.equal((await stats()).autoTest.running, true);
      const response = await manual();
      assert.equal(response.status, 409);
      assert.equal((await response.json()).error.code, 'test_running');
      assert.equal(state.posts, 1);
    } finally {
      resume.resolve();
      await automatic;
    }
    assert.equal(relay.getTests()[0].state, 'running');
    assert.equal((await manual()).status, 409);
    assert.equal(state.posts, 1);

    state.job = { state: 'completed', results: [{ target: { account: state.accounts[0].user },
      state: 'completed', analysis: { prediction: 'model-a', used_outputs: 3 } }] };
    await relay.pollLunaTests();
    state.now += 30 * 60000;
    await relay.sync();
    assert.equal(relay.pickAutoLunaCandidate()?.id, id);
    const manualEntered = Promise.withResolvers();
    const manualResume = Promise.withResolvers();
    state.beforeCreate = () => { manualEntered.resolve(); return manualResume.promise; };
    const request = manual();
    try {
      await Promise.race([manualEntered.promise, request.then(() => assert.fail('manual POST was skipped'))]);
      assert.equal(await relay.maybeRunAutoLunaTest(), null);
      assert.equal(state.posts, 2);
    } finally {
      manualResume.resolve();
      assert.equal((await request).status, 202);
    }
  });
});

test('P1-3: creation failure cools down for 30m and queued/running jobs time out after 20m', async () => {
  await withFingerprintRelay(async ({ state, restart, manual, stats }) => {
    const relay = await restart();
    state.reject = true;
    await relay.maybeRunAutoLunaTest();
    const failed = relay.getTests()[0];
    assert.equal(failed.state, 'failed');
    assert.equal(failed.error, 'fingerprint_unavailable');
    assert.equal(Date.parse(failed.finishedAt), state.now);
    state.reject = false;
    for (const delta of [1000, 30 * 60000 - 1001, 1]) {
      state.now += delta;
      await relay.sync();
      await relay.maybeRunAutoLunaTest();
      assert.equal(state.posts, delta === 1 ? 2 : 1);
    }
    for (const [i, status] of ['running', 'queued'].entries()) {
      state.job = { state: status };
      state.now += 20 * 60000;
      await relay.sync();
      await relay.pollLunaTests();
      assert.equal(relay.getTests()[0].state, 'running');
      state.now++;
      await relay.pollLunaTests();
      const timedOut = relay.getTests()[0];
      assert.equal(timedOut.state, 'failed');
      assert.equal(timedOut.error, 'fingerprint_job_timeout');
      assert.equal(timedOut.continuation.attempt, i + 1);
      assert.equal((await stats()).autoTest.running, false);
      if (!i) assert.equal((await manual()).status, 202);
    }
    // A due continuation must not bypass the creation failure cooldown, even after restart.
    state.now += 60_000;
    await relay.sync();
    state.reject = true;
    await relay.maybeRunAutoLunaTest();
    assert.equal(relay.getTests()[0].error, 'fingerprint_unavailable');
    assert.equal(state.posts, 4);
    state.reject = false;
    state.now += 1000;
    const restored = await restart();
    assert.equal(await restored.maybeRunAutoLunaTest(), null);
    assert.equal(state.posts, 4);
  });
});

test('P1-4: failed disk results, foreign targets, ties, 20m gaps and isolated tests', async () => {
  await withFingerprintRelay(async ({ state, account, id, dir, manual, restart, stats }) => {
    const luna = 'gpt-5.6-luna';
    const result = { state: 'failed', target: { model: 'gpt-6.3-astra', account: account.user },
      analysis: { prediction: luna, used_outputs: 3 } };
    writeFixture(join(dir, 'jobs', 'failed.json'), { results: [result] });
    const relay = await restart();
    assert.equal(relay.rest.scanLatest().size, 0);
    assert.equal((await manual()).status, 202);
    state.job = { state: 'completed', results: [{ ...result, state: 'completed', target: { account: 'other@example.com' } }] };
    await relay.pollLunaTests();
    const mismatch = relay.getTests()[0];
    assert.equal(mismatch.state, 'failed');
    assert.equal(mismatch.error, 'target_account_mismatch');
    assert.equal(mismatch.prediction, null);
    assert.equal(mismatch.usedOutputs, 0);
    assert.equal(relay.rest.get(id), null);
    const votes = ['model-a', 'model-b', 'model-c'].map(prediction => ({ prediction, usedOutputs: 1 }));
    assert.deepEqual(decideRoundTopModel(votes), { decided: false, winner: null,
      counts: { 'model-a': 1, 'model-b': 1, 'model-c': 1 }, validRuns: 3, isLuna: false });
    assert.equal(decideRoundTopModel([...votes.slice(1), { prediction: luna, usedOutputs: 1 }]).isLuna, true);
    state.now += 21 * 60000;
    await relay.sync();
    assert.equal((await manual()).status, 202);
    state.job.results.push({ state: 'completed', target: { accountName: ' p1@EXAMPLE.com ' },
      analysis: { prediction: 'model-a', used_outputs: 1 } });
    await relay.pollLunaTests();
    assert.equal(relay.getTests()[0].prediction, 'model-a');
    assert.equal(relay.getTests()[0].continuation.attempt, 2);
    assert.equal((await stats()).tests[0].continuation.pending, true);
    relay.rest.mark(id, account.user, {}, state.now - restDuration);
    await relay.sync();
    assert.equal((await stats()).tests[0].continuation.pending, false);
    const response = await manual();
    assert.equal(response.status, 409);
    const { error } = await response.json();
    assert.equal(error.code, 'rest_proxy_isolated');
    assert.match(error.message, /先移出静置区/);
    const partial = { id, user: account.user, state: 'failed', jobId: 'late', usedOutputs: 0 };
    await relay.handleCompletedTest(partial, state.now + 46 * 60000);
    assert.equal(partial.continuation.pending, false);
    assert.equal(partial.continuation.attempt, 1);
  });
});

test('P1-5: restart resumes 2/3, votes on attempt three and prunes completed or expired rounds', async () => {
  await withFingerprintRelay(async ({ state, file, account, id, restart }) => {
    let relay = await restart();
    const rounds = () => JSON.parse(readFileSync(file, 'utf8')).rounds;
    for (const [index, prediction] of ['gpt-5.6-luna', 'model-a', 'gpt-5.6-luna'].entries()) {
      if (index === 2) {
        assert.equal(rounds()[id].runs.length, 2);
        relay = await restart();
        assert.equal(relay.pickAutoLunaCandidate(), null);
      }
      state.now += 60_000;
      await relay.sync();
      const started = await relay.maybeRunAutoLunaTest();
      assert.equal(started.id, id);
      state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
        analysis: { prediction, used_outputs: 1 } }] };
      await relay.pollLunaTests();
      assert.equal(started.continuation.attempt, index + 1);
    }
    assert.equal(relay.getTests()[0].roundVerdict.winner, 'gpt-5.6-luna');
    assert.ok(relay.rest.get(id));
    assert.deepEqual(rounds(), {});
    const other = idOf('codex/other');
    await relay.handleCompletedTest({ id: other, user: 'other@example.com', jobId: 'old', state: 'failed' });
    assert.ok(rounds()[other]);
    state.now += 45 * 60000 + 1;
    await restart();
    assert.deepEqual(rounds(), {});
  });
});

test('P1-6: one empty snapshot preserves cooldown and rest, two confirm departure', async () => {
  await withFingerprintRelay(async ({ state, account, id, restart, stats }) => {
    const resting = makeAccount({ pin: 'codex/resting', user: 'resting@example.com' });
    const restId = idOf(resting.pin);
    const accounts = [account, resting];
    state.accounts = accounts;
    const relay = await restart();
    relay.rest.mark(restId, resting.user, {}, state.now - restDuration);
    relay.getTests().unshift({ id, state: 'completed', finishedAt: new Date(state.now).toISOString() });
    await relay.sync();
    for (const refresh of [relay.sync, relay.enforceRest]) {
      state.accounts = [];
      await refresh();
      assert.equal(relay.rest.get(restId).missingSince, undefined);
      assert.equal(relay.pool.entries.size, 2);
      state.accounts = accounts;
      await relay.sync();
      assert.equal((await stats()).autoTest.pendingNewCount, 0);
      assert.equal(relay.pickAutoLunaCandidate(), null);
      assert.equal(state.posts, 0);
    }
    state.accounts = [];
    await relay.sync();
    await relay.enforceRest();
    assert.ok(relay.rest.get(restId).missingSince);
    assert.equal(relay.pool.entries.size, 0);
  });
});

test('SW-1: weekly-only quotas govern allocation and protection, with 5h taking precedence', () => {
  const now = 1_700_000_000_000;
  const user = 'weekly@example.org';
  const account = makeAccount({ user, pin: 'codex/weekly' });
  const job = { model: 'gpt-6.3-astra' };
  for (const [used, expected, name = '7 days', short] of [
    [1, 'ready'], [79, 'ready'], [80, 'ready'], [84, 'ready'],
    [85, 'protected'], [95, 'hard_protected'], [100, 'quota'],
    [90, 'ready', '7 days', 25], [100, 'quota', '7 days', 25],
    [1, 'ready', '5 hours'], [1, 'ready', '24 hours'], [85, 'protected', '24 hours'],
  ]) {
    const pool = new Pool({ now: () => now });
    const card = makeCard({ user, readAt: now, short, week: used });
    if (short === undefined) {
      card.plan = 'self_serve_business_prolite';
      card.windows = [{ name, used }];
    }
    pool.replace([account], [card]);
    const [entry] = pool.entries.values();
    assert.equal(pool.state(entry), expected, JSON.stringify(card.windows));
    if (expected !== 'ready') {
      assert.throws(() => pool.pick(job), { code: 'quota_protection_wait' });
      continue;
    }
    if ((short ?? used) >= 80) {
      assert.throws(() => pool.pick({ ...job, evaluation: true }), { code: 'quota_protection_wait' });
    } else {
      const evaluated = pool.pick({ ...job, evaluation: true });
      assert.equal(evaluated.user, user);
      pool.release(evaluated, { status: 200 });
    }
    assert.equal(pool.pick(job).user, user);
  }
});

test('SW-2: missing, malformed, failed and stale quotas stay unknown', () => {
  const now = 1_700_000_000_000;
  const user = 'invalid@example.org';
  const account = makeAccount({ user, pin: 'codex/invalid' });
  const pool = new Pool({ now: () => now });
  const card = makeCard({ user, readAt: now });
  const boundary = now - 30 * 60_000;
  for (const patch of [
    null, { windows: [] }, { error: 'timeout' }, { readError: 'timeout' },
    { readAt: 'invalid' }, { readAt: new Date(boundary - 1).toISOString() },
    ...[NaN, -Infinity, -1, null, '1'].map(used => ({ windows: [...card.windows, { name: 'extra', used }] })),
  ]) {
    pool.replace([account], patch ? [{ ...card, ...patch }] : []);
    assert.equal(pool.state([...pool.entries.values()][0]), 'unknown');
    assert.throws(() => pool.pick({ model: 'gpt-6.3-astra' }), { code: 'quota_read_unavailable' });
  }
  pool.replace([account], [makeCard({ user, readAt: boundary })]);
  assert.equal(pool.state([...pool.entries.values()][0]), 'ready');
});

test('SW-3: weekly-only cards render, allow evaluation and suppress expected isolation noise', async () => {
  await withDashboard('mock-page', async ({ get, stats, tick }) => {
    const account = { id: 'abcdef', state: 'ready', short: null, week: 1 };
    Object.assign(stats, { accounts: [account], restIsolated: true, restUnisolatedUsers: [],
      restBlockedQuotaCount: 2, quotaErrors: 0, available: 1, ready: 1 });
    get('filter').value = 'enabled';
    const item = { dataset: { id: account.id }, querySelector: () => ({}) };
    get('pool').children.push(item);
    await tick();
    assert.match(item.innerHTML, /5 小时.*无此窗.*7 天.*>1%/);
    assert.doesNotMatch(item.innerHTML, /额度未知|预警/);
    assert.equal(get('run').disabled, false);
    assert.equal(get('note').textContent, '');
    account.week = 80;
    get('filter').value = 'attention';
    await tick();
    assert.match(item.innerHTML, /预警/);
    assert.equal(get('run').disabled, true);
    assert.match(get('note').textContent, /1 个号达到 80% 预警/);
    stats.quotaErrors = 1;
    await tick();
    assert.match(get('note').textContent, /1 个活跃账号额度刷新异常/);
  });
});

test('M1: both dashboard copies have identical SHA-256 digests', () => {
  const digest = path => createHash('sha256').update(readFileSync(new URL(path, import.meta.url))).digest('hex');
  assert.equal(digest('../dashboard.html'), digest('../relay/dashboard.html'));
});

// Execute the shipped inline script. Replacing innerHTML creates new button objects,
// just as it would in the browser. Drive its real polling callback without sleeping.
async function withDashboard(token, run) {
  const elements = new Map();
  function get(id) {
    if (!elements.has(id)) elements.set(id, {
      dataset: {}, children: [], querySelectorAll: () => [], focus() {}, classList: { remove() {} },
      addEventListener(name, fn) { this['on' + name] = fn; }
    });
    return elements.get(id);
  }
  const box = get('rest-list');
  let buttons = [], writes = 0, timer;
  Object.defineProperty(box, 'innerHTML', {set(html) {
    writes++;
    buttons = [...html.matchAll(/<button ([^>]+)>([^<]*)<\/button>/g)].map(([, attrs, textContent]) => {
      const dataset = {};
      for (const [, name, value] of attrs.matchAll(/data-([\w-]+)="([^"]*)"/g)) {
        dataset[name.replace(/-(\w)/g, (_, c) => c.toUpperCase())] = value;
      }
      return { dataset, textContent, disabled: /\bdisabled\b/.test(attrs) };
    });
  }});
  box.querySelectorAll = selector => buttons.filter(b =>
    Object.keys(b.dataset).some(key => selector === '[data-' + key.replace(/[A-Z]/g, c => '-' + c.toLowerCase()) + ']'));
  const row = { id: 'aabbccddeeff', email: 'test@example.org', present: true, remainingMs: 3605000 };
  const stats = { service: 'magpie-relay', healthy: true, evidenceVersion: 2, accounts: [], rest: [row],
    restIsolated: false, restUnisolatedUsers: [row.email], autoTest: { enabled: false } };
  const state = {
    get, stats, row, posts: [], polls: 0, writes: () => writes, button: () => buttons.at(-1),
    async tick() {
      assert.equal(timer.delay, 2500);
      row.remainingMs -= timer.delay;
      await timer.callback();
    }
  };
  const server = http.createServer((req, res) => {
    if (!req.url.startsWith('/stats')) return res.writeHead(404).end();
    state.polls++;
    res.end(JSON.stringify(stats));
  });
  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const location = new URL('http://127.0.0.1:' + server.address().port + '/');
    const html = readFileSync(new URL('../dashboard.html', import.meta.url), 'utf8');
    const script = new Script(html.match(/<script>([\s\S]*?)<\/script>/)[1], { filename: 'dashboard.inline.js' });
    await script.runInNewContext({
      location, URL, DOMException, AbortSignal: { timeout: ms => ms },
      document: { getElementById: get, querySelector: () => ({ content: token }),
        querySelectorAll: () => [], addEventListener() {} },
      window: { matchMedia: () => ({ matches: true }) },
      clearTimeout() {}, setTimeout(callback, delay) { timer = { callback, delay }; return timer; },
      fetch(url, options) {
        assert.equal(url.origin, location.origin);
        if (options.method === 'POST') {
          state.posts.push({ url, ...options });
          return state.post();
        }
        return fetch(url);
      }
    });
    assert.notEqual(get('health').textContent, '监控断开');
    await run(state);
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

test('I10: 2.5s polls preserve the list within an hour and force confirmation follows the ID across redraws', async () => {
  await withDashboard('mock-page', async state => {
    const { button, get, row, tick, writes, posts } = state;
    assert.match(get('note').textContent, /未被黑洞代理隔离.*test@example\.org.*自定义代理冲突/);
    const original = button();
    original.onclick();
    await tick();
    assert.equal(writes(), 1);
    assert.equal(button(), original);
    await tick(); // ceil(remaining hours) changes from 2 to 1 before confirmation.
    assert.notEqual(button(), original);
    assert.equal(button().dataset.left, '1');
    let finish;
    state.post = () => new Promise(resolve => { finish = resolve; });
    const pending = get('rest-confirm-accept').onclick();
    assert.equal(posts[0].url.pathname, '/rest/release');
    assert.equal(posts[0].url.searchParams.get('force'), '1');
    assert.equal(posts[0].url.searchParams.get('id'), row.id);
    assert.equal(posts[0].body, 'mock-page');
    assert.equal(posts[0].signal, 30000);
    const busy = button();
    assert.equal(busy.disabled, true);
    assert.equal(busy.textContent, '处理中…');
    await tick();
    assert.equal(button(), busy);
    row.on = true;
    await tick();
    assert.notEqual(button(), busy);
    assert.equal(button().disabled, true);
    assert.equal(button().textContent, '处理中…');
    await get('rest-confirm-accept').onclick();
    assert.equal(posts.length, 1);
    finish(Response.json({ error: { code: 'rest_proxy_isolated', message: 'generic' } }, { status: 409 }));
    await pending;
    assert.match(get('rest-note').textContent, /仍被黑洞代理隔离，请先移出静置区再测/);
    assert.equal(button().disabled, false);
    assert.equal(button().textContent, '强制移出');
    button().onclick();
    get('rest-confirm-cancel').onclick();
    await get('rest-confirm-accept').onclick();
    assert.equal(posts.length, 1);
  });
});

test('I11: timeout, body abort and relay 504 each refresh status before restoring rest actions', async () => {
  await withDashboard('', async state => {
    const { get, row, button, posts } = state;
    row.canRelease = true;
    row.remainingMs = 2500;
    await state.tick();
    for (const post of [
      () => Promise.reject(new DOMException('late', 'TimeoutError')),
      () => ({ ok: true, json: async () => { throw new DOMException('late', 'AbortError'); } }),
      () => Response.json({error: {code: 'relay_timeout'}}, { status: 503 }),
      () => Response.json({error: 'relay_timeout'}, { status: 504 })
    ]) {
      state.post = post;
      const polls = state.polls;
      get('rest-note').textContent = '';
      const pending = button().onclick();
      assert.equal(button().disabled, true);
      assert.equal(posts.at(-1).signal, 30000);
      assert.deepEqual(JSON.parse(posts.at(-1).body), { id: row.id, force: false });
      await pending;
      assert.equal(get('rest-note').textContent, '操作超时，结果待确认，正在刷新状态…');
      assert.equal(state.polls, polls + 1);
      assert.equal(button().disabled, false);
    }
  });
});

test('I11: proxy timeout survives the relay error envelope and mark rollback', async () => {
  await withRestRelay(async ({ state, post, rest, id }) => {
    state.beforeSave = async () => { throw new DOMException('late', 'TimeoutError'); };
    const response = await post('mark');
    assert.equal(response.status, 503);
    assert.equal((await response.json()).error.code, 'relay_timeout');
    assert.equal(rest.get(id), null);
  });
});

test('M4: cleared pruning requires both strict time bounds and survives reload', () => {
  const dir = makeTempDir();
  try {
    const file = join(dir, 'rest.json'), jobs = join(dir, 'jobs');
    mkdirSync(jobs);
    const now = Date.UTC(2026, 11, 21), day = 86400000;
    const at = age => new Date(now - age).toISOString();
    const cleared = {
      older: { at: at(40 * day + 1) }, equal: { at: at(40 * day) },
      later: { at: at(31 * day) }, boundary: { at: at(30 * day) },
      recent: { at: at(day) }, unknown: { at: 'invalid' }
    };
    writeFixture(file, { records: [], cleared });
    writeFixture(join(jobs, 'a.json'), { createdAt: at(day), results: [] });
    writeFixture(join(jobs, 'z.json'), { createdAt: at(40 * day), state: 'queued' });
    const reload = () => new RestRegistry({ file, jobs, now: () => now });
    const reg = reload();
    reg.enforce([], now, { scan: false });
    assert.equal(reg.cleared.size, 6);
    assert.equal(reg.enforce([]).changed, true);
    assert.deepEqual([...reload().cleared.keys()], ['equal', 'later', 'boundary', 'recent', 'unknown']);
    rmSync(join(jobs, 'z.json'));
    rmSync(join(jobs, 'a.json'));
    reg.enforce([]);
    assert.deepEqual([...reload().cleared.keys()], ['boundary', 'recent', 'unknown']);
    assert.equal(reg.enforce([]).changed, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('M4: an incomplete job scan keeps old cleared entries and prevents an old diagnosis from returning', () => {
  const dir = makeTempDir();
  try {
    const file = join(dir, 'rest.json'), jobs = join(dir, 'jobs');
    const account = makeAccount({ pin: 'test', user: 'old@example.org' });
    const now = Date.UTC(2026, 11, 21);
    const reg = new RestRegistry({ file, jobs, now: () => now });
    reg.cleared.set(account.user, { at: '2026-10-01T00:00:00Z' });
    reg.enforce([account]); // The directory cannot be listed.
    assert.equal(reg.cleared.size, 1);
    mkdirSync(jobs);
    const path = join(jobs, 'old.json');
    for (const content of ['{', '{}', '{"createdAt":"invalid"}']) {
      writeFileSync(path, content);
      reg.enforce([account]);
      assert.equal(reg.cleared.size, 1);
    }
    writeFixture(path, { createdAt: '2026-09-01T00:00:00Z', results: [{
      state: 'completed', target: { account: account.user, model: 'gpt-6.3-astra' },
      analysis: { prediction: 'gpt-5.6-luna', used_outputs: 3 }
    }] });
    reg.enforce([account]);
    assert.equal(reg.cleared.size, 1);
    assert.equal(reg.records.size, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('F1: ID collisions never give adjacent fibers the same color at 2, 3, 8 or 16 lanes', () => {
  const html = readFileSync(new URL('../dashboard.html', import.meta.url), 'utf8');
  const source = html.match(/<script>([\s\S]*?)<\/script>/)[1];
  const start = source.indexOf('const FIBER_PALETTE');
  const end = source.indexOf('function fiberTopology', start);
  assert.ok(start >= 0 && end > start);
  const assign = new Script(source.slice(start, end) + '\nassignFiberColors').runInNewContext({});
  const ids = Array.from({length: 128}, (_, i) => Object.freeze({id: i.toString(16).padStart(6, '0')}));
  const groups = new Map();
  for (const lane of ids) {
    const [color] = assign([lane]);
    if (!groups.has(color)) groups.set(color, []);
    groups.get(color).push(lane);
  }
  assert.equal(groups.size, 8);
  const collisions = [...groups.values()].find(group => group.length >= 16);
  for (const count of [2, 3, 8, 16]) {
    for (const group of [ids, collisions]) {
      const lanes = Object.freeze(group.slice(0, count));
      const colors = assign(lanes);
      assert.equal(colors.length, count);
      assert.deepEqual(colors, assign(lanes));
      colors.forEach((color, i) => {
        assert.ok(groups.has(color));
        if (i) assert.notEqual(color, colors[i - 1]);
      });
    }
  }
});

test('F2: one white trunk routes staggered colors, live and recent lanes blink with white orbs across polls', async () => {
  const page = readFileSync(new URL('../dashboard.html', import.meta.url), 'utf8');
  assert.doesNotMatch(page, /fiber-demo-toggle|fiberDemo|演示|fiber-input/);
  assert.match(page, /\.core-line\.blink\{animation:fiberBlink /);
  assert.match(page, /@keyframes fiberBlink/);
  assert.doesNotMatch(page, /@media\(prefers-reduced-motion:reduce\)[^}]*\.fiber-orb/);
  assert.doesNotMatch(page, /@media\(prefers-reduced-motion:reduce\)[^}]*\*\{animation:none/);
  assert.match(page, /<animateMotion dur="/);
  await withDashboard('mock-page', async ({get, stats, row, tick, posts}) => {
    const stage = get('fiber-stage');
    let html = stage.innerHTML, writes = 0;
    Object.defineProperty(stage, 'innerHTML', {get: () => html, set(value) { html = value; writes++; }});
    const branches = () => [...html.matchAll(/<g class="fiber-lane (\w+)" data-id="([^"]+)" color="([^"]+)">([\s\S]*?)<\/g>/g)];
    const checkFlow = () => {
      assert.equal((html.match(/class="fiber-trunk"/g) || []).length, 1);
      assert.doesNotMatch(html, /fiber-input|演示|aabbcc|marked|asleep|offline/);
      const trunk = html.match(/<g class="fiber-trunk">([\s\S]*?)<\/g>\s*(?=<g style=|<text )/)?.[1];
      assert.match(trunk, /class="core-line" stroke="#eef7ff" d="M\d+ \d+ H\d+"/);
      const inputs = [...trunk.matchAll(/class="fiber-orb" data-target="([^"]+)" color="([^"]+)" style="--delay:([^;]+);[^>]*>[\s\S]*?class="orb-core" fill="([^"]+)"/g)];
      const lanes = branches(), lit = lanes.filter(m => ['fast', 'afterglow'].includes(m[1]));
      assert.deepEqual(inputs.map(m => [m[1], m[2], m[4]]), lit.map(m => [m[2], m[3], m[3]]));
      assert.equal(new Set(inputs.map(m => m[3])).size, lit.length);
      assert.equal((html.match(/class="fiber-orb"/g) || []).length, lit.length * 2);
      lanes.forEach(([, mode, id, color, body], i) => {
        if (i) assert.notEqual(color, lanes[i - 1][3]);
        assert.match(body, /class="sheath" d="M[^"]+ C/);
        assert.match(body, /class="coupler"/);
        if (mode === 'fast' || mode === 'afterglow') {
          assert.match(body, /class="core-line blink"/);
          assert.match(body, /class="ripple"/);
          assert.ok(body.includes('class="fiber-orb" data-target="' + id + '" color="#ffffff"'));
          assert.match(body, /class="orb-core" fill="#ffffff"/);
        } else {
          assert.match(body, /class="core-line"/);
          assert.doesNotMatch(body, /blink|ripple|orb|wave|animate/);
        }
      });
      const rest = html.match(/<g class="fiber-rest">([\s\S]*?)<\/g>/)?.[1];
      assert.match(rest, /1 个静置隔离/);
      assert.doesNotMatch(rest, /fast|pulse|wave|animate|carrier|glow|blink|orb|ripple|coupler/);
    };
    assert.match(html, /<svg/);
    assert.equal(branches().length, 0);
    checkFlow();
    stats.now = 100000;
    stats.ready = true;
    stats.accounts = [
      {id: 'idle01', state: 'ready'}, {id: 'idle02', state: 'ready'},
      {id: 'cold01', state: 'cooling'}, {id: 'active', state: 'busy', active: 1},
      {id: row.id.slice(0, 6), state: 'busy', active: 1}, {id: row.id, state: 'ready'},
      {id: 'marked', state: 'ready', lunaMarked: true}, {id: 'asleep', state: 'ready', restSince: '2026-12-20'},
      {id: 'offline', state: 'off'}, {id: 'routeB', state: 'busy', active: 1}
    ];
    await tick();
    assert.notEqual(get('health').textContent, '监控断开');
    assert.deepEqual(branches().map(m => [m[2], m[1]]), [
      ['active', 'fast'], ['routeB', 'fast'], ['idle01', 'carrier'], ['idle02', 'carrier'], ['cold01', 'dim']
    ]);
    assert.match(html, />传输中</);
    checkFlow();
    const before = writes;
    for (let n = 0; n < 2; n++) {
      stats.now += 2500;
      stats.waiting = n + 1;
      stats.accounts[0].readAt = stats.now;
      stats.accounts[3].active++;
      await tick();
      assert.equal(writes, before);
      assert.equal(get('fiber-waiting').textContent, String(stats.waiting));
    }
    stats.accounts[0].active = 1;
    await tick();
    assert.deepEqual(branches()[0].slice(1, 3), ['fast', 'idle01']);
    assert.equal(writes, before + 1);
    checkFlow();
    for (const a of stats.accounts) {
      a.active = 0;
      if (a.state === 'busy') a.state = 'ready';
    }
    stats.history = ['active', 'cold01', row.id.slice(0, 6)].map(id => ({id, status: 204, time: stats.now}));
    await tick();
    assert.equal(stage.dataset.core, 'sending');
    assert.match(html, />刚完成</);
    assert.deepEqual(branches().filter(m => m[1] === 'afterglow').map(m => m[2]), ['active']);
    checkFlow();
    stats.now += 2500;
    stats.history[0].time = stats.now;
    await tick();
    assert.equal(writes, before + 2);
    stats.now += 14999;
    stats.accounts[2].state = 'protected';
    await tick();
    assert.equal(writes, before + 3);
    assert.match(html, />刚完成</);
    checkFlow();
    stats.now++;
    await tick();
    assert.ok(branches().every(m => ['carrier', 'dim'].includes(m[1])));
    assert.doesNotMatch(html, /fiber-orb|blink|ripple/);
    checkFlow();
    assert.equal(posts.length, 0);
  });
});

test('F2b: a short request outside the first eight ready accounts gets a visible route until expiry', async () => {
  await withDashboard('', async ({get, stats, tick}) => {
    stats.now = 25000;
    stats.accounts = Array.from({length: 10}, (_, i) => ({id: 'lane0' + i, state: 'ready'}));
    stats.history = [{id: 'lane09', time: 24200, status: 200}];
    await tick();
    const stage = get('fiber-stage');
    assert.match(stage.innerHTML, /class="fiber-lane afterglow" data-id="lane09"/);
    assert.equal((stage.innerHTML.match(/data-target="lane09"/g) || []).length, 2);
    stats.now += 15000;
    await tick();
    assert.doesNotMatch(stage.innerHTML, /lane09|fiber-orb|blink|ripple/);
  });
});

test('F3: eight visible lanes prioritize traffic, expire complete 2xx afterglow and share activity colors', async () => {
  await withDashboard('', async ({get, stats, tick}) => {
    stats.now = 50000;
    stats.accounts = Array.from({length: 10}, (_, i) => ({id: 'acc00' + i, state: i < 7 ? 'protected' : 'ready'}));
    stats.accounts[9].active = 1;
    stats.history = [
      {id: 'acc007', status: 204, time: 36000},
      {id: 'acc008', status: 200, time: 49000, incomplete: true},
      {id: 'acc008', status: 500, time: 49000},
      {id: 'acc006', status: 200, time: 49000}
    ];
    await tick();
    const lanes = () => [...get('fiber-stage').innerHTML.matchAll(/class="fiber-lane (\w+)" data-id="([^"]+)" color="([^"]+)"/g)];
    assert.equal(lanes().length, 8);
    assert.deepEqual(lanes().slice(0, 4).map(m => [m[2], m[1]]),
      [['acc009', 'fast'], ['acc007', 'afterglow'], ['acc008', 'carrier'], ['acc006', 'dim']]);
    assert.ok(get('recent').innerHTML.includes('--fiber-color:' + lanes()[1][3]));
    assert.equal(get('fiber-more').textContent, '+2 个其他账号');
    stats.now += 2500;
    await tick();
    assert.equal(lanes()[1][1], 'carrier');
    stats.backoff = 10000;
    await tick();
    assert.equal(get('fiber-stage').dataset.core, 'backoff');
    stats.healthy = false;
    await tick();
    assert.equal(get('fiber-stage').dataset.core, 'offline');
    assert.ok(lanes().every(m => m[1] === 'dim'));
  });
});

test('Audio-1: prepare passes input_audio unmodified and /v1/models keeps audio modality', async () => {
  const payload = {
    model: 'gpt-6.3-astra',
    input: [
      { role: 'user', content: [{ type: 'input_audio', data: 'UklGRg==', format: 'wav' }] },
      { type: 'function_call_output', output: [{ type: 'input_audio', data: 'AAAA', format: 'wav' }] }
    ]
  };
  const raw = Buffer.from(JSON.stringify(payload));
  const prepared = prepare({ data: structuredClone(payload), raw }, {});
  assert.equal(prepared.filtered, 0);
  assert.equal(prepared.job.hasAudio, true);
  assert.equal(prepared.job.model, 'codex/gpt-6.3-astra');
  const forwarded = JSON.parse(prepared.raw.toString('utf8'));
  assert.equal(forwarded.input[0].content[0].type, 'input_audio');
  assert.equal(forwarded.input[1].output[0].type, 'input_audio');

  const dir = makeTempDir();
  const rest = new RestRegistry({ file: join(dir, 'rest.json'), jobs: join(dir, 'jobs') });
  const mockUpstream = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url === '/v1/models') {
      return res.end(JSON.stringify({
        data: [{ id: 'codex/gpt-6.3-astra', modalities: { input: ['text', 'image', 'audio'] } }]
      }));
    }
    res.end(JSON.stringify({ data: [] }));
  });
  await new Promise(r => mockUpstream.listen(0, '127.0.0.1', r));
  const { server } = createRelay({ port: mockUpstream.address().port, rest, syncRestProxies: null });
  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const r = await fetch(`http://127.0.0.1:${server.address().port}/v1/models`, {
      headers: { authorization: 'Bearer test' }
    });
    assert.equal(r.status, 200);
    const body = await r.json();
    assert.deepEqual(body.data[0].modalities.input, ['text', 'image', 'audio']);
  } finally {
    server.closeAllConnections();
    server.close();
    mockUpstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Audio-2: upstream audio-unsupported error immediately rests, blocks, syncs blackhole proxy and disables account', async () => {
  const dir = makeTempDir();
  const pin = 'codex/audio-downgraded';
  const user = 'audio-bad@example.com · Team';
  const id = idOf(pin);
  const pinOk = 'codex/audio-healthy';
  const userOk = 'audio-ok@example.com · Team';
  const idOk = idOf(pinOk);
  let onState = true;
  const syncCalls = [];
  const disabled = [];

  const mockUpstream = http.createServer((req, res) => {
    if (req.url.startsWith('/v1/magpie/accounts')) {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ data: [makeAccount({ pin, user, on: onState }), makeAccount({ pin: pinOk, user: userOk, on: true })] }));
    }
    if (req.url.startsWith('/v1/magpie/quotas/cards')) {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ data: [makeCard({ user, readAt: Date.now() }), makeCard({ user: userOk, readAt: Date.now(), short: 50 })] }));
    }
    if (req.url === '/v1/responses') {
      res.writeHead(400, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: { code: 'invalid_request_error', message: "Invalid value: 'input_audio'. This model does not support audio input." } }));
    }
    res.writeHead(404).end();
  });
  await new Promise(r => mockUpstream.listen(0, '127.0.0.1', r));
  const rest = new RestRegistry({ file: join(dir, 'rest.json'), jobs: join(dir, 'jobs') });
  const { server, pool, sync } = createRelay({
    port: mockUpstream.address().port,
    rest,
    interval: 60_000,
    restInterval: 60_000,
    syncRestProxies: async users => {
      syncCalls.push([...users]);
      return { changed: true, isolatedUsers: users.map(u => u.toLowerCase()), unisolatedUsers: [] };
    },
    disableAccount: async acc => {
      disabled.push(acc.user);
      onState = false;
    }
  });
  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const relayPort = server.address().port;
    await sync();
    assert.equal(pool.state(pool.entries.get(id)), 'ready');

    const res = await fetch(`http://127.0.0.1:${relayPort}/v1/responses`, {
      method: 'POST',
      headers: { authorization: 'Bearer test', 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'gpt-6.3-astra', input: [{ role: 'user', content: [{ type: 'input_audio', data: 'UklGRg==', format: 'wav' }] }] })
    });
    assert.equal(res.status, 400);
    // Synchronously blocked before async transaction completes
    assert.notEqual(pool.state(pool.entries.get(id)), 'ready');
    await new Promise(r => setTimeout(r, 80));
    const rec = rest.get(id);
    assert.ok(rec);
    assert.equal(rec.job, 'audio-unsupported');
    assert.equal(rec.prediction, 'gpt-5.6-luna');
    assert.ok(syncCalls.some(list => list.includes(user)));
    assert.deepEqual(disabled, [user]);
    assert.equal(pool.state(pool.entries.get(idOk)), 'ready');
    const stats = await (await fetch(`http://127.0.0.1:${relayPort}/stats`)).json();
    assert.equal(stats.audioRejects, 1);
  } finally {
    server.closeAllConnections();
    server.close();
    mockUpstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Audio-3: malformed audio payload errors do not trigger downgrade isolation', () => {
  assert.equal(isAudioUnsupportedError('invalid_request_error', 'Invalid base64 audio data'), false);
  assert.equal(isAudioUnsupportedError('invalid_request_error', 'Audio file format must be wav or mp3'), false);
  assert.equal(isAudioUnsupportedError('invalid_request_error', 'Audio duration is too long'), false);
  assert.equal(isAudioUnsupportedError('invalid_request_error', "Invalid value: 'input_audio'"), true);
  assert.equal(isAudioUnsupportedError('audio_not_supported', 'Request rejected'), true);
  const mon = new Monitor(400, {}, false);
  mon.write(Buffer.from(JSON.stringify({ error: { code: 'invalid_request_error', message: 'Failed to decode audio: corrupt header' } })));
  const res = mon.finish();
  assert.equal(Boolean(res.audioUnsupported), false);
});

test('P1: GET /anime.umd.js serves motion bundle independently of directory name', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'relay-p1-'));
  const rest = new RestRegistry({ file: join(dir, 'rest.json'), jobs: join(dir, 'jobs') });
  const { server } = createRelay({
    pool: new Pool(),
    rest,
    port: 1,
    interval: 60000,
    restInterval: 60000,
    configDir: dir,
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const relayPort = server.address().port;
    const res = await fetch(`http://127.0.0.1:${relayPort}/anime.umd.js`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') || '', /javascript/);
    const body = await res.text();
    assert.ok(body.length > 10000);
  } finally {
    server.closeAllConnections();
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('P2: publish metadata, DATA_DIR default, clean package tree, and no private references', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  if (!process.env.MAGPIE_RELAY_DATA_DIR) {
    assert.match(DATA_DIR.replace(/\\/g, '/'), /\/\.config\/magpie\/codex-relay$/);
  }
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'magpie-plugin-codex-relay');
  assert.equal(pkg.license, 'MIT');
  assert.equal(pkg.publishConfig?.access, 'public');
  assert.equal(pkg.publishConfig?.registry, 'https://registry.npmjs.org');
  assert.ok(pkg.repository?.url?.includes('github.com/Linianfan/magpie-plugin-codex-relay'));
  assert.ok(Array.isArray(pkg.keywords) && pkg.keywords.includes('magpie-plugin'));
  assert.ok(Array.isArray(pkg.files) && pkg.files.includes('LICENSE') && pkg.files.includes('THIRD_PARTY_NOTICES.md'));
  assert.equal(existsSync(join(root, 'LICENSE')), true);
  assert.equal(existsSync(join(root, 'THIRD_PARTY_NOTICES.md')), true);
  assert.equal(existsSync(join(root, '.gitignore')), true);
  for (const forbidden of [
    'page-token.txt',
    join('relay', 'cooldown.json'),
    join('page', 'anime.es.js'),
    'CODEX_FIBER_UI_ORDER.md',
    'CODEX_FIBER_V2_ORDER.md',
    'CODEX_UPGRADE_ORDER.md',
    'DELIVERY_FOR_CODEX.md',
  ]) {
    assert.equal(existsSync(join(root, forbidden)), false, `should not exist: ${forbidden}`);
  }
  const privateToken = ['oh', 'my', 'api'].join('');
  const scanFiles = pkg.files.filter(f => /\.(mjs|js|html|md|json)$/i.test(f) && f !== 'page/anime.umd.js');
  for (const rel of scanFiles) {
    const content = readFileSync(join(root, rel), 'utf8').toLowerCase();
    assert.equal(content.includes(privateToken), false, `private reference found in ${rel}`);
  }
  const testContent = readFileSync(fileURLToPath(import.meta.url), 'utf8').toLowerCase();
  assert.equal(testContent.includes(privateToken), false, 'private reference found in test/relay.test.mjs');
});

test('P3: page/boot.js redirects without fetch so Magpie sandbox CSP cannot block it', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const boot = readFileSync(join(root, 'page', 'boot.js'), 'utf8');
  assert.equal(/\bfetch\s*\(/.test(boot), false);
  assert.match(boot, /location\.replace\(target\)/);
  assert.match(boot, /setTimeout\(/);
});

const astraModel = 'codex/gpt-6.3-astra';
const nextTurn = () => new Promise(resolve => setImmediate(resolve));

test('P0-01 + P1-01: audio gate precedes queue drain and survives a failed disk write', async () => {
  await withFingerprintRelay(async ({ state, account, restart, id, stats, manual, respond }) => {
    const relay = await restart();
    relay.rest.file = join(relay.rest.jobs, 'missing', 'rest.json');
    writeFileSync(dirname(relay.rest.file), 'block mkdir');
    let queued;
    state.forward = res => {
      queued = relay.pool.acquire({ model: astraModel }, AbortSignal.timeout(1000)).catch(e => e);
      res.writeHead(400).end(JSON.stringify({ error: { code: 'unsupported_audio' } }));
    };
    assert.equal((await respond(true)).status, 400);
    assert.equal((await queued).status, 503);
    for (let i = 0; i < 40; i++) { if ((await stats()).tests.some(t => t.jobId === 'job-1')) break; await nextTurn(); }
    assert.equal(state.posts, 1);
    assert.equal((await stats()).audioVerifyHolds.length, 1);
    assert.equal((await stats()).rest.length, 0);
    state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
      analysis: { prediction: 'gpt-5.6-luna', used_outputs: 3 } }] };
    await relay.pollLunaTests();
    assert.equal(relay.rest.get(id), null);
    assert.equal(relay.pool.state(relay.pool.entries.get(id)), 'off');
    assert.ok((await stats()).persistenceError);
    assert.equal((await stats()).audioVerifyHolds.length, 1);
    assert.equal((await manual()).status, 409);
    assert.equal(state.posts, 1);
    relay.rest.file = join(relay.rest.jobs, '..', 'rest.json');
    await relay.sync();
    assert.equal(relay.rest.get(id).kind, 'luna');
    assert.equal(relay.rest.get(id).job, 'job-1');
    assert.equal((await stats()).audioVerifyHolds.length, 0);
    assert.equal((await stats()).restPersistError, '');
  });
});

test('P0-02: expired custom route, related identity and stale pool cannot launch a manual job', async () => {
  await withFingerprintRelay(async ({ state, account, restart, id, manual }) => {
    state.options = { syncRestProxies: async users => ({ isolatedUsers: [], unisolatedUsers: users }) };
    const { rest, pool, sync } = await restart();
    rest.mark(id, account.user, {}, state.now - restDuration);
    await sync();
    assert.equal((await manual()).status, 409);
    rest.remove(id);
    rest.mark('abcdef012345', account.user, {});
    assert.equal((await manual()).status, 409);
    rest.remove('abcdef012345');
    await sync();
    pool.entries.get(id).user = 'foreign@example.org';
    assert.equal((await manual()).status, 409);
    pool.entries.delete(id);
    assert.equal((await manual()).status, 409);
    assert.equal(state.posts, 0);
  });
});

test('P0-02: expired rest cards expose release without testing or dragging', async () => {
  await withDashboard('', async ({ row, tick, get, button }) => {
    Object.assign(row, { canRelease: true, remainingMs: 0 });
    await tick();
    assert.equal(button().dataset.release, row.id);
    assert.deepEqual(get('rest-list').querySelectorAll('[data-test]'), []);
    const html = readFileSync(new URL('../dashboard.html', import.meta.url), 'utf8');
    assert.doesNotMatch(html.slice(html.indexOf('function renderRest('), html.indexOf('function render(s)')), /draggable|ondragstart/);
  });
});

test('P0-03: corrupt and unreadable registries reject writes until explicitly reloaded', () => {
  const dir = makeTempDir();
  try {
    const file = join(dir, 'rest.json');
    const rest = new RestRegistry({ file, jobs: dir });
    assert.equal(rest.loadState, 'missing');
    for (const raw of ['{', '{}', '{"records":[{}]}', '{"records":[],"cleared":[]}']) {
      writeFileSync(file, raw);
      rest.load();
      assert.equal(rest.loadState, 'corrupt');
      assert.ok(rest.lastLoadError);
      assert.equal(rest.persist(), false);
      assert.throws(() => rest.mark('123abc', 'broken@example.org', {}), { status: 503 });
      assert.equal(rest.records.size, 0);
      assert.equal(readFileSync(file, 'utf8'), raw);
    }
    rest.file = dir;
    rest.load();
    assert.equal(rest.loadState, 'unreadable');
    assert.equal(rest.persist(), false);
    rest.file = file;
    writeFixture(file, { records: [] });
    rest.load();
    assert.equal(rest.loadState, 'valid');
    assert.equal(rest.lastLoadError, '');
    assert.equal(rest.persist(), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('P0-03 + 10.1: local config blackholes survive corrupt rest state and refresh', async () => {
  await withFingerprintRelay(async ({ dir, state, account, restart, stats, manual }) => {
    const file = join(dir, 'rest.json');
    const proxy = join(dir, 'providers.json');
    const key = account.user.toLowerCase();
    writeFileSync(file, '{');
    writeFixture(proxy, [{ id: 'codex', accountProxies: { [key]: REST_BLACKHOLE_PROXY } }]);
    state.options = { syncRestProxies: syncMagpieRestProxies, configDir: dir };
    const relay = await restart();
    assert.equal((await stats()).accounts[0].state, 'off');
    writeFixture(proxy, []);
    await relay.sync();
    const report = await stats();
    assert.equal(report.restLoadState, 'corrupt');
    assert.ok(report.restLoadError);
    assert.equal(report.persistenceError, report.restLoadError);
    assert.equal(report.restIsolated, false);
    assert.equal(report.accounts[0].state, 'off');
    assert.equal((await manual()).status, 409);
    assert.equal(readFileSync(file, 'utf8'), '{');
    let saves = 0;
    state.options = { syncRestProxies: async () => { saves++; } };
    const again = await restart();
    assert.throws(() => again.rest.mark('123abc', account.user, {}), { status: 503 });
    await again.sync();
    assert.equal(saves, 0);
  });
});

test('P1-01: mark, release and remove roll back storage failures and restore isolation', async () => {
  await withRestRelay(async ({ state, post, rest, id, key, pool, sync, stats }) => {
    const file = rest.file;
    rest.cleared.set(key, { at: new Date(state.now - 1).toISOString(), job: 'old' });
    assert.ok(rest.persist());
    const fail = async action => {
      const snapshot = structuredClone([rest.records, rest.cleared, rest.emailCounts]);
      const disk = readFileSync(file, 'utf8');
      rest.file = join(file, 'bad');
      assert.equal((await post(action, { force: true })).status, 503);
      assert.deepEqual([rest.records, rest.cleared, rest.emailCounts], snapshot);
      assert.equal(readFileSync(file, 'utf8'), disk);
      assert.ok((await stats()).restPersistError);
      rest.file = file;
    };
    await fail('mark');
    assert.equal(pool.state(pool.entries.get(id)), 'ready');
    assert.equal((await post('mark')).status, 200);
    await fail('release');
    assert.equal(state.proxies[key], REST_BLACKHOLE_PROXY);
    assert.equal(pool.state(pool.entries.get(id)), 'off');
    state.accounts = [];
    await sync();
    await sync();
    await fail('remove');
    assert.equal(state.proxies[key], REST_BLACKHOLE_PROXY);
  });
});

test('P1-02: proxy save includes edits made during authentication and snapshot recheck', async () => {
  const dir = makeTempDir();
  try {
    const file = join(dir, 'providers.json');
    writeFixture(join(dir, 'web-page.json'), { key: 'test' });
    const write = routing => writeFixture(file, [{ id: 'codex', routing, accountProxies: { other: 'direct' } }]);
    let saved;
    const users = ['rest'];
    Object.defineProperty(users, 0, { get() { write('rechecked'); return 'rest'; } });
    await syncMagpieRestProxies(users, { configDir: dir, fetchImpl: async (url, options) => {
      if (!options.body) {
        write('after-auth');
        return { headers: { getSetCookie: () => ['session=test'] } };
      }
      saved = JSON.parse(options.body);
      return { ok: true };
    } });
    assert.equal(saved.routing, 'rechecked');
    assert.deepEqual(saved.accountProxies, { other: 'direct', rest: REST_BLACKHOLE_PROXY });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('P1-03 + P1-08: allowance 429 stays disabled until a fresh off then on', async () => {
  const hold = Promise.withResolvers();
  let now = Date.now();
  const pool = new Pool({ now: () => now, disableAccount: () => hold.promise });
  const a = makeAccount({ pin: 'codex/quota', user: 'quota@example.org' });
  const id = idOf(a.pin);
  const refresh = (on, seq) => pool.replace([{ ...a, on }], [makeCard({ user: a.user, readAt: now })], undefined, seq);
  const state = () => pool.state(pool.entries.get(id));
  refresh(true);
  const lease = pool.pick({ model: astraModel });
  const mon = new Monitor(429, {}, false);
  mon.write(Buffer.from('{"error":{"code":"invalid_request_error","message":"out of its allowance"}}'));
  const result = mon.finish();
  assert.equal(result.httpStatus, 429);
  assert.equal(result.status, 429);
  assert.equal(result.accountQuota, true);
  pool.release(lease, result);
  assert.ok(pool.delay(id));
  now += 60_000;
  refresh(true);
  assert.equal(state(), 'off');
  const stale = ++pool.syncSeq;
  hold.resolve();
  await nextTurn();
  refresh(false, stale);
  refresh(true);
  assert.equal(state(), 'off');
  refresh(false);
  refresh(true, stale);
  assert.equal(state(), 'off');
  refresh(true);
  assert.equal(state(), 'ready');
});

test('P1-04: reservations exclude ordinary traffic through POST, restart and terminal state', async () => {
  await withFingerprintRelay(async ({ state, account, id, manual, restart }) => {
    let relay = await restart();
    const held = Promise.withResolvers(), entered = Promise.withResolvers();
    state.beforeCreate = () => { entered.resolve(); return held.promise; };
    const posting = manual();
    try {
      await Promise.race([entered.promise, posting.then(() => assert.fail('no POST'))]);
      assert.equal(relay.pool.pick({ model: astraModel }), undefined);
      assert.equal(relay.pool.state(relay.pool.entries.get(id)), 'busy');
    } finally {
      held.resolve();
      await posting;
    }
    assert.equal(relay.pool.reservations.size, 1);
    relay = await restart();
    assert.equal(relay.pool.pick({ model: astraModel }), undefined);
    const queued = relay.pool.acquire({ model: astraModel }, AbortSignal.timeout(1500));
    state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
      analysis: { prediction: 'gpt-6.3-astra', used_outputs: 3 } }] };
    await relay.pollLunaTests();
    const lease = await queued;
    assert.equal(lease.id, id);
    assert.equal((await manual()).status, 409);
    relay.pool.release(lease, { status: 200 });
    assert.equal(relay.pool.reservations.size, 0);
  });
});

test('P1-04: rejected POST, queued timeout and revocation release the reservation', async () => {
  await withFingerprintRelay(async ({ state, account, restart, manual, dir }) => {
    let relay = await restart();
    state.reject = true;
    assert.equal((await manual()).status, 503);
    assert.equal(relay.pool.reservations.size, 0);
    state.reject = false;
    assert.equal((await manual()).status, 202);
    writeFixture(join(dir, 'tests.json'), { tests: [{ ...relay.getTests()[0], state: 'queued' }] });
    relay = await restart();
    assert.equal(relay.pool.reservations.size, 1);
    state.now += 20 * 60_000 + 1;
    await relay.sync();
    await relay.pollLunaTests();
    assert.equal(relay.pool.reservations.size, 0);
    assert.equal((await manual()).status, 202);
    account.on = false;
    await relay.sync();
    assert.equal(relay.pool.reservations.size, 0);
    assert.equal((await manual()).status, 409);
  });
});

test('P1-05: text requests and unsupported audio formats never isolate Astra', async () => {
  assert.equal(isAudioUnsupportedError('unsupported_audio_format', 'Unsupported audio format'), false);
  assert.equal(isAudioUnsupportedError('invalid_request_error', 'This model does not support the audio codec'), false);
  for (const code of ['unsupported_audio', 'model_cannot_accept_audio', 'audio_not_supported']) {
    assert.equal(isAudioUnsupportedError(code), true);
  }
  await withFingerprintRelay(async ({ state, restart, respond, stats }) => {
    await restart();
    for (const [audio, code] of [[false, 'unsupported_audio'], [true, 'unsupported_audio_format']]) {
      state.forward = res => res.writeHead(400).end(JSON.stringify({ error: { code } }));
      assert.equal((await respond(audio)).status, 400);
    }
    assert.equal((await stats()).audioRejects, 0);
  });
});

test('P1-06: invalid JSON, failed envelopes and unfinished SSE cannot teach affinity or quality', () => {
  const pool = new Pool();
  const a = makeAccount({ pin: 'codex/bad', user: 'bad@example.org' });
  for (const [stream, text] of [[false, ''], [false, '{'], [false, '{"status":"failed"}'],
    [false, '{"error":{"message":"bad"}}'], [true, 'data: {"type":"response.created","response":{"id":"resp_x"}}\n\ndata: [DONE]\n\n'],
    [true, 'data: {bad}\n\ndata: {"type":"response.completed"}\n\n']]) {
    pool.replace([a], [makeCard({ user: a.user, readAt: Date.now() })]);
    pool.pauses.clear();
    const lease = pool.pick({ model: astraModel, session: 'session' });
    const monitor = new Monitor(200, { 'openai-model': 'gpt-6.3-astra' }, stream);
    monitor.write(Buffer.from(text));
    const result = monitor.finish();
    assert.ok(result.failed || result.incomplete, text);
    pool.release(lease, result);
    assert.equal(pool.sticky.size, 0);
    assert.equal(pool.quality.size, 0);
  }
});

test('P1-07: SSE merges data fields with split CRLF, CR and LF and discards oversized events', () => {
  for (const nl of ['\r\n', '\r', '\n']) {
    const monitor = new Monitor(200, {}, true);
    const body = [': ping', 'event: response.completed', 'data: {"type":"response.completed",',
      'data: "response":{"id":"resp_ok","model":"gpt-6.3-astra"}}', '', 'data: [DONE]', '', ''].join(nl);
    for (const byte of Buffer.from(body)) monitor.write(Buffer.from([byte]));
    const result = monitor.finish();
    assert.equal(result.response, 'resp_ok');
    assert.equal(result.status, 200);
    assert.ok(!result.observationError);
  }
  const monitor = new Monitor(200, {}, true);
  for (let i = 0; i < 3; i++) monitor.write(Buffer.from('data: ' + 'x'.repeat(1024 * 1024) + '\n'));
  monitor.write(Buffer.from('data: {"type":"response.completed","response":{"id":"resp_bad"}}\n\ndata: [DONE]\n\n'));
  const result = monitor.finish();
  assert.ok(result.observationError);
  assert.equal(result.response, undefined);
  assert.notEqual(result.status, 200);
  const chat = new Monitor(200, {}, true);
  chat.write(Buffer.from('data: {"object":"chat.completion.chunk","choices":[{"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n'));
  assert.equal(chat.finish().status, 200);
});

test('P1-08 + P1-09: small 529 retries once, large 529 streams before EOF without replay', async () => {
  await withFingerprintRelay(async ({ state, restart, respond }) => {
    state.accounts.push(makeAccount({ pin: 'codex/spare', user: 'spare@example.org' }));
    const { pool } = await restart();
    let calls = 0;
    state.forward = res => ++calls === 1
      ? res.writeHead(529).end('{"error":{"code":"invalid_request_error"}}')
      : res.end('{"id":"resp_ok"}');
    assert.equal((await respond(false)).status, 200);
    assert.equal(calls, 2);
    pool.pauses.clear();
    const bytes = Buffer.alloc(1024 * 1024 + 1, 'a');
    let upstream;
    state.forward = res => { calls++; upstream = res; res.writeHead(529); res.write(bytes); };
    try {
      const response = await respond(false);
      assert.equal(response.status, 529);
      upstream.end('tail');
      assert.deepEqual(Buffer.from(await response.arrayBuffer()), Buffer.concat([bytes, Buffer.from('tail')]));
      assert.equal(calls, 3);
    } finally {
      upstream?.end();
    }
  });
});

test('P1-10: replayed jobs cannot add votes or repeat isolation across a restart', async () => {
  await withFingerprintRelay(async ({ restart, state, account, id, file }) => {
    let relay = await restart();
    const partial = { id, user: account.user, jobId: 'a', state: 'completed', prediction: 'gpt-5.6-luna', usedOutputs: 2 };
    await relay.handleCompletedTest({ ...partial });
    relay = await restart();
    await relay.handleCompletedTest({ ...partial });
    const rounds = JSON.parse(readFileSync(file, 'utf8')).rounds;
    assert.equal(rounds[id].runs.length, 1);
    const full = { ...partial, jobId: 'b', usedOutputs: 3 };
    await relay.handleCompletedTest({ ...full });
    const original = relay.rest.get(id);
    assert.ok(original);
    state.now += 1000;
    await relay.handleCompletedTest({ ...full });
    assert.equal(relay.rest.get(id), original);
    relay = await restart();
    await relay.handleCompletedTest({ ...full });
    assert.equal(relay.rest.get(id).restSince, original.restSince);
  });
});

test('P1-11: only Astra targets count and three samples without a prediction stay undecided', async () => {
  await withFingerprintRelay(async ({ state, restart, account, id, manual }) => {
    const relay = await restart();
    const complete = async (model, prediction) => {
      assert.equal((await manual()).status, 202);
      state.job = { state: 'completed', results: [{ state: 'completed',
        target: { model, account: account.user }, analysis: { prediction, used_outputs: 3 } }] };
      await relay.pollLunaTests();
      return relay.getTests()[0];
    };
    const wrong = await complete('other', 'gpt-5.6-luna');
    assert.equal(wrong.error, 'target_model_mismatch');
    assert.equal(wrong.prediction, null);
    assert.equal(relay.rest.get(id), null);
    const pending = await complete(astraModel, null);
    assert.equal(pending.continuation.pending, true);
    assert.equal(pending.roundVerdict, null);
    assert.equal((await complete('gpt-6.3-astra', 'gpt-6.3-astra')).roundVerdict.decided, true);
  });
});

test('P1-12: close during token lookup aborts dispatch and prevents later POSTs', async () => {
  await withFingerprintRelay(async ({ state, restart }) => {
    const relay = await restart();
    const entered = Promise.withResolvers(), hold = Promise.withResolvers();
    state.beforeToken = () => { entered.resolve(); return hold.promise; };
    const run = relay.maybeRunAutoLunaTest();
    await Promise.race([entered.promise, run.then(() => assert.fail('token lookup skipped'))]);
    await new Promise(resolve => relay.server.close(resolve));
    hold.resolve();
    assert.equal(await run, null);
    assert.equal(await relay.maybeRunAutoLunaTest(), null);
    assert.equal(state.posts, 0);
    assert.equal(relay.pool.reservations.size, 0);
  });
});

test('P1-14: release rejects non-boolean force and retest before side effects', async () => {
  await withRestRelay(async ({ post, rest, account, id, state }) => {
    rest.mark(id, account.user, {});
    for (const key of ['force', 'retest']) {
      for (const value of ['false', 0, 1, null, []]) {
        assert.equal((await post('release', { force: true, [key]: value })).status, 400);
      }
    }
    assert.deepEqual(state.calls, []);
    assert.ok(rest.get(id));
  });
});

function isolatedHost(run, setup = '') {
  const dir = makeTempDir();
  try {
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', setup + 'await (' + run.toString() + ')()'], {
      cwd: new URL('../', import.meta.url), encoding: 'utf8', timeout: 10000,
      env: { ...process.env, USERPROFILE: dir, HOME: dir, MAGPIE_RELAY_DATA_DIR: dir,
        MAGPIE_RELAY_REST_FILE: '', MAGPIE_RELAY_TESTS_FILE: '', MAGPIE_RELAY_AUTO_TEST_FILE: '' }
    });
    assert.equal(result.status, 0, String(result.error || result.stderr));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('P1-12 + P1-15: single startup, failed listen recovery and non-OK relay impostor', () => {
  isolatedHost(async () => {
    const { default: http } = await import('node:http');
    const { default: assert } = await import('node:assert/strict');
    const blocker = http.createServer();
    await new Promise(resolve => blocker.listen(0, '127.0.0.1', resolve));
    process.env.CODEX_RELAY_PORT = String(blocker.address().port);
    let checks = 0;
    globalThis.fetch = async url => {
      if (!url.endsWith('/stats')) return Response.json({ data: [] });
      checks++;
      return Response.json({ service: 'magpie-relay' }, { status: 503 });
    };
    const { ensureLocalRelay } = await import('./relay-entry.mjs');
    const listen = http.Server.prototype.listen;
    const attempts = [];
    http.Server.prototype.listen = function (...args) { attempts.push(this); return listen.apply(this, args); };
    const failed = await Promise.allSettled([ensureLocalRelay(), ensureLocalRelay()]);
    assert.deepEqual(failed.map(r => r.reason?.code), ['EADDRINUSE', 'EADDRINUSE']);
    assert.equal(checks, 1);
    assert.equal(attempts.length, 1);
    assert.equal(attempts[0].listening, false);
    await new Promise(resolve => blocker.close(resolve));
    await Promise.all([ensureLocalRelay(), ensureLocalRelay()]);
    await ensureLocalRelay();
    assert.equal(checks, 2);
    assert.equal(attempts.length, 2);
    assert.equal(attempts[1].listening, true);
    await new Promise(resolve => attempts[1].close(resolve));
  });
});

test('P1-13: an interrupted confirmation body stays inside the page request handler', () => {
  isolatedHost(async () => {
    const { default: http } = await import('node:http');
    const { default: assert } = await import('node:assert/strict');
    const { startCodexRelayPage } = await import('./service.mjs');
    const listen = http.Server.prototype.listen;
    http.Server.prototype.listen = function () { return listen.call(this, 0, '127.0.0.1'); };
    const { server } = startCodexRelayPage();
    await new Promise(resolve => server.once('listening', resolve));
    const handle = server.listeners('request')[0];
    const host = '127.0.0.1:' + server.address().port;
    const req = { url: '/evaluation', method: 'POST', headers: { host, origin: 'http://' + host,
      'content-type': 'text/plain', 'content-length': '36' },
      async *[Symbol.asyncIterator]() { throw new Error('interrupted'); } };
    let status, data;
    const res = { writeHead(code) { status = code; }, end(body) { data = JSON.parse(body); } };
    await handle(req, res);
    assert.equal(status, 503);
    assert.deepEqual(data, { error: 'relay_unavailable' });
    await new Promise(resolve => server.close(resolve));
  });
});

test('P1-01: a recovered mark and release clear only the failed audio hold', async () => {
  await withFingerprintRelay(async ({ state, account, id, restart, stats, respond }) => {
    state.options = { autoTestEnabled: false };
    const relay = await restart();
    const { rest, server, pool } = relay;
    const file = rest.file;
    writeFileSync(file, '{"records":[]}');
    rest.file = join(file, 'bad');
    state.forward = res => res.writeHead(400).end('{"error":{"code":"audio_not_supported"}}');
    assert.equal((await respond(true)).status, 400);
    for (let i = 0; i < 40; i++) { if ((await stats()).tests.some(t => t.jobId === 'job-1')) break; await nextTurn(); }
    assert.equal(state.posts, 1);
    state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
      analysis: { prediction: 'gpt-5.6-luna', used_outputs: 3 } }] };
    await relay.pollLunaTests();
    assert.ok((await stats()).restPersistError);
    assert.equal((await stats()).audioVerifyHolds.length, 1);
    rest.file = file;
    await relay.sync();
    assert.equal(rest.get(id).kind, 'luna');
    assert.equal((await stats()).audioVerifyHolds.length, 0);
    assert.equal((await stats()).restPersistError, '');
    const post = action => fetch('http://127.0.0.1:' + server.address().port + '/rest/' + action, {
      method: 'POST', headers: { 'content-type': 'application/json',
        [action === 'mark' ? 'x-confirm-rest' : 'x-confirm-release']: '1' },
      body: JSON.stringify({ id, force: true, retest: false })
    });
    assert.equal((await post('mark')).status, 200);
    assert.equal(pool.state(pool.entries.get(id)), 'off');
    assert.equal((await post('release')).status, 200);
    assert.equal(pool.state(pool.entries.get(id)), 'ready');
    assert.equal((await stats()).restPersistError, '');
  });
});

test('10.1: provider refresh uses only the injected configuration directory', async () => {
  await withFingerprintRelay(async ({ dir, state, account, restart, stats, manual }) => {
    state.options = { syncRestProxies: syncMagpieRestProxies, configDir: dir };
    const { sync } = await restart();
    assert.equal((await stats()).accounts[0].state, 'ready');
    writeFixture(join(dir, 'providers.json'), { providers: [
      { id: 'codex', accountProxies: { [account.user]: REST_BLACKHOLE_PROXY } }
    ] });
    await sync();
    assert.equal((await stats()).accounts[0].state, 'off');
    assert.equal((await manual()).status, 409);
    assert.equal(state.posts, 0);
  });
});

test('P1-04 + P1-10: zero-delay continuation can reserve the account after terminal handling', async () => {
  await withFingerprintRelay(async ({ state, account, restart, manual }) => {
    state.options = { continuationDelayMs: 0 };
    const relay = await restart();
    assert.equal((await manual()).status, 202);
    const entered = Promise.withResolvers();
    state.beforeCreate = () => entered.resolve();
    state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
      analysis: { prediction: 'gpt-6.3-astra', used_outputs: 1 } }] };
    await relay.pollLunaTests();
    const abort = AbortSignal.timeout(1500);
    await Promise.race([entered.promise, once(abort, 'abort').then(() => assert.fail('continuation did not start'))]);
    assert.equal(state.posts, 2);
    assert.equal(relay.pool.reservations.size, 1);
    while (relay.getTests().length < 2 && !abort.aborted) await nextTurn();
    assert.equal(relay.getTests()[0].jobId, 'job-2');
  });
});

test('P1-09: client abort during oversized 529 drains the lease without a retry', async () => {
  await withFingerprintRelay(async ({ state, restart, respond }) => {
    state.accounts.push(makeAccount({ pin: 'codex/spare', user: 'spare@example.org' }));
    const { pool } = await restart();
    const closed = Promise.withResolvers();
    let calls = 0;
    state.forward = res => {
      calls++;
      res.once('close', () => closed.resolve());
      res.writeHead(529);
      res.write(Buffer.alloc(4 * 1024 * 1024));
    };
    const response = await respond(false);
    await response.body.cancel();
    await Promise.race([closed.promise, once(AbortSignal.timeout(2000), 'abort').then(() => assert.fail('upstream stuck'))]);
    await nextTurn();
    assert.equal(calls, 1);
    assert.ok([...pool.metrics.values()].every(m => m.active === 0));
  });
});

test('P2-01: mixed windows use the same cost for ranking and service time, preserving affinity', () => {
  const pool = new Pool();
  const accounts = ['dual','weekly'].map(user => makeAccount({ user, pin: 'codex/' + user }));
  const cards = accounts.map(({ user }) => makeCard({ user, readAt: Date.now(), short: 2, week: user === 'dual' ? 96 : 30 }));
  cards[1].windows.shift();
  pool.replace(accounts, cards);
  const job = { model: astraModel, session: 'session' };
  const first = pool.pick(job);
  assert.equal(first.pin, accounts[0].pin);
  assert.equal(pool.metrics.get(first.id).finish, 1.02);
  pool.release(first, { status: 200, response: 'resp_owner' });
  for (const request of [job, { model: astraModel, previous: 'resp_owner' }]) {
    const next = pool.pick(request);
    assert.equal(next.id, first.id);
    assert.ok(next.affinity);
    pool.release(next, { status: 200 });
  }
});

test('P2-01: new and returning accounts start at the live floor, a zero cannot monopolize requests', () => {
  const pool = new Pool();
  const accounts = ['old','new'].map(user => makeAccount({ user, pin: 'codex/' + user }));
  const cards = accounts.map(({ user }) => makeCard({ user, readAt: Date.now(), short: 0 }));
  const pick = () => {
    const lease = pool.pick({ model: astraModel });
    pool.release(lease, { status: 200 });
    return lease.pin;
  };
  pool.replace(accounts.slice(0,1), cards);
  for (let i = 0; i < 100; i++) pick();
  pool.replace(accounts, cards);
  const metric = pool.metrics.get(idOf(accounts[1].pin));
  assert.equal(metric.finish, 100);
  metric.finish = 0;
  assert.equal(new Set(Array.from({length: 4}, pick)).size, 2);
  pool.replace([accounts[0], {...accounts[1], on: false}], cards);
  for (let i = 0; i < 50; i++) pick();
  pool.replace(accounts, cards);
  assert.equal(metric.finish, pool.metrics.get(idOf(accounts[0].pin)).finish);
  assert.equal(new Set(Array.from({length: 4}, pick)).size, 2);
});

test('P2-02: 529 retries a spare declaring the fully qualified model exactly once', async () => {
  await withFingerprintRelay(async ({ state, restart, respond }) => {
    state.accounts.push(makeAccount({ pin: 'codex/spare', user: 'spare@example.org', models: [astraModel] }));
    await restart();
    const pins = [];
    state.forward = (res, req) => {
      pins.push(req.headers['x-magpie-account']);
      if (pins.length === 1) return res.writeHead(529).end('{}');
      res.end('{"id":"resp_ok"}');
    };
    assert.equal((await respond(false)).status, 200);
    assert.deepEqual(pins, state.accounts.map(a => a.pin));
  });
});

test('P2-03: nested retry hints ignore invalid numbers and cap all sources at one day', () => {
  const retry = (headers, error = {}) => {
    const monitor = new Monitor(429, headers, false);
    monitor.observe({ error });
    return monitor.result.retryMs;
  };
  assert.equal(retry({}, { headers: { 'Retry-After': '1.5', 'Retry-After-Ms': '1800' } }), 1800);
  assert.equal(retry({}, { headers: null, resets_in_seconds: -4, retry_after: 2 }), 2000);
  assert.equal(retry({ 'retry-after-ms': 'Infinity' }, { retry_after: 'NaN' }), 0);
  for (const headers of [{ 'retry-after': '1e300' }, { 'retry-after-ms': '1e25' },
    { 'Retry-After': new Date(Date.now() + 3 * 86400000).toUTCString() }]) {
    assert.equal(retry(headers), 86400000);
  }
  for (const name of ['resets_in_seconds', 'retry_after']) {
    assert.equal(retry({}, { [name]: 1e308 }), 86400000);
    assert.equal(retry({}, { [name]: Infinity }), 0);
  }
  const pool = new Pool({ now: () => 123, restored: { all: 1e100 } });
  assert.equal(pool.delay('all'), 86400000);
  for (const ms of [NaN, Infinity, -1, 1e100]) {
    pool.pause('all', ms);
    assert.equal(pool.pauses.get('all'), 86400123);
  }
});

function relayPost(server, path, body, extra = {}) {
  return fetch('http://127.0.0.1:' + server.address().port + path, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-confirm-test': '1',
      'x-confirm-rest': '1', 'x-confirm-release': '1', authorization: 'Bearer test', ...extra },
    body, signal: AbortSignal.timeout(5000)
  });
}

test('P2-04: admin wire and decoded bodies are limited, audio retains the model budget, malformed UTF-8 fails', async () => {
  const { gzipSync } = await import('node:zlib');
  await withFingerprintRelay(async ({ state, restart, id }) => {
    const { server } = await restart();
    let forwards = 0;
    state.forward = res => { forwards++; res.end('{"id":"resp_ok"}'); };
    const padding = 'A'.repeat(65536);
    const body = JSON.stringify({ enabled: false, id, padding });
    for (const path of ['/test/auto','/test/luna','/rest/mark','/rest/release','/rest/remove']) {
      assert.equal((await relayPost(server, path, body)).status, 413);
      assert.equal((await relayPost(server, path, gzipSync(body), { 'content-encoding': 'gzip' })).status, 413);
    }
    const bad = Buffer.concat([Buffer.from('{"model":"gpt-6.3-astra","enabled":false,"input":"'),
      Buffer.from([0xc3, 0x28]), Buffer.from('"}')]);
    for (const path of ['/test/auto','/v1/responses']) assert.equal((await relayPost(server, path, bad)).status, 400);
    assert.equal(forwards, 0);
    const audio = JSON.stringify({ model: astraModel, input: [{ content: [{ type: 'input_audio', data: padding }] }] });
    assert.equal((await relayPost(server, '/v1/responses', audio)).status, 200);
    assert.equal(forwards, 1);
  });
});

test('P2-05: ambiguous prefixes never dispatch or modify rest, complete IDs isolate only their owner', async () => {
  await withFingerprintRelay(async ({ state, restart, stats }) => {
    state.accounts = [735, 2947].map(n => makeAccount({ pin: 'codex/collision-' + n, user: n + '@example.org' }));
    const ids = state.accounts.map(a => idOf(a.pin));
    const short = ids[0].slice(0, 6);
    assert.equal(ids[1].slice(0, 6), short);
    const { server } = await restart();
    const post = (action, data) => relayPost(server, '/rest/' + action, JSON.stringify(data));
    await nextTurn();
    const reject = async path => {
      const res = await relayPost(server, path, JSON.stringify({ id: short, force: true }));
      assert.equal(res.status, 409);
      assert.equal((await res.json()).error.code, 'ambiguous_account_id');
    };
    await reject('/test/luna');
    await reject('/rest/mark');
    assert.equal((await post('mark', { id: ids[1] })).status, 200);
    await reject('/rest/release');
    await reject('/rest/remove');
    const rows = (await stats()).accounts;
    assert.deepEqual(rows.map(a => a.id), [short, short]);
    assert.deepEqual(rows.map(a => a.fullId), ids);
    assert.deepEqual(rows.map(a => Boolean(a.lunaMarked)), [false, true]);
    assert.equal((await relayPost(server, '/test/luna', JSON.stringify({ id: ids[0] }))).status, 202);
    assert.equal((await stats()).tests[0].id, ids[0]);
    assert.equal((await post('release', { id: ids[1], force: true, retest: false })).status, 200);
  });
});

test('P2-05: cards, drag targets, actions and latest results use full IDs even with identical short IDs', async () => {
  await withDashboard('', async ({ get, stats, tick }) => {
    const ids = ['abcdef000001', 'abcdef000002'];
    stats.accounts = ids.map(fullId => ({ id: 'abcdef', fullId, state: 'ready', week: 10 }));
    stats.tests = [{ id: ids[1], jobId: 'second-only', state: 'completed' }];
    get('filter').value = 'all';
    const cards = ids.map(id => ({ dataset: { id }, querySelector: () => ({}) }));
    get('pool').children.push(...cards);
    await tick();
    assert.deepEqual(cards.map(c => c.dataset.account), ids);
    const html = get('luna-list').innerHTML;
    for (const id of ids) for (const attr of ['account','test','mark-rest']) assert.ok(html.includes('data-' + attr + '="' + id + '"'));
    assert.equal(html.match(/second-only/g)?.length, 1);
  });
});

test('P2-06: bad runtime files are reported, preserved after writes and never opt into automatic tests', async () => {
  await withFingerprintRelay(async ({ state, dir, restart, stats, manual, respond }) => {
    const cooldownFile = join(dir, 'cooldown.json');
    state.options = { autoTestEnabled: undefined, cooldownFile, pool: undefined };
    state.now = Date.now();
    const names = ['auto-test.json', 'tests.json', 'cooldown.json'];
    for (const name of names) writeFileSync(join(dir, name), '{bad');
    const relay = await restart();
    const info = await stats();
    assert.equal(info.autoTest.enabled, false);
    assert.ok(info.autoTest.loadError && info.testsLoadError && info.cooldownLoadError);
    assert.ok(info.persistenceError);
    assert.equal(await relay.maybeRunAutoLunaTest(), null);
    state.forward = res => res.end('{"id":"resp_test"}');
    assert.equal((await respond(false)).status, 200);
    assert.equal((await manual()).status, 202);
    for (const name of names) assert.equal(readFileSync(join(dir, name), 'utf8'), '{bad');
  });
});

test('P2-06: plugin startup uses one custom directory even with a broken cooldown file', () => {
  isolatedHost(async () => {
    const { default: http } = await import('node:http');
    const { default: assert } = await import('node:assert/strict');
    const { mkdirSync, writeFileSync, readFileSync } = await import('node:fs');
    const { join } = await import('node:path');
    const { DATA_DIR } = await import('./relay/config.mjs');
    const dir = join(DATA_DIR, 'custom');
    mkdirSync(dir);
    for (const name of ['cooldown.json','tests.json','rest.json','continuations.json']) writeFileSync(join(dir, name), '{bad');
    writeFileSync(join(dir, 'auto-test.json'), '{"enabled":false}');
    const request = globalThis.fetch;
    globalThis.fetch = async () => Response.json({ data: [] });
    const listen = http.Server.prototype.listen;
    let server;
    http.Server.prototype.listen = function () { server = this; return listen.call(this, 0, '127.0.0.1'); };
    const { ensureLocalRelay } = await import('./relay-entry.mjs');
    await ensureLocalRelay({ dataDir: dir });
    try {
      const stats = await (await request('http://127.0.0.1:' + server.address().port + '/stats')).json();
      assert.equal(stats.autoTest.enabled, false);
      assert.equal(stats.autoTest.loadError, '');
      assert.ok(stats.cooldownLoadError && stats.testsLoadError && stats.restLoadError && stats.continuationLoadError);
      assert.equal(readFileSync(join(dir, 'cooldown.json'), 'utf8'), '{bad');
    } finally { await new Promise(resolve => server.close(resolve)); }
  });
});

test('P2-07: locks survive live owners, expire only after death and age, refresh and invalidate reports immediately', () => {
  isolatedHost(async () => {
    const { default: assert } = await import('node:assert/strict');
    const { existsSync, mkdirSync, writeFileSync, readFileSync, utimesSync } = await import('node:fs');
    const { spawnSync } = await import('node:child_process');
    const { join } = await import('node:path');
    const { DATA_DIR } = await import('./relay/config.mjs');
    const { reports } = await import('./relay/reports.mjs');
    const { runSuite } = await import('./relay/evaluate.mjs');
    const dir = join(DATA_DIR, 'reports');
    mkdirSync(dir);
    const file = join(dir, 'evaluation.lock');
    const old = Date.now() - 3600000;
    const dead = spawnSync(process.execPath, ['-e', '']).pid;
    assert.ok(dead > 0);
    const read = () => JSON.parse(readFileSync(file, 'utf8'));
    const put = (pid, time) => writeFileSync(file, JSON.stringify({ pid, startedAt: time, updatedAt: time, instanceId: 'other' }));
    globalThis.fetch = async () => Response.json({ healthy: false });
    for (const [pid, at] of [[process.pid, old], [dead, Date.now()]]) {
      put(pid, at);
      assert.equal(reports().lockAt, at);
      await assert.rejects(async () => runSuite(), /evaluation_running/);
      assert.equal(read().instanceId, 'other');
    }
    put(dead, old);
    assert.equal(reports().lockAt, null);
    let pulse;
    const interval = globalThis.setInterval;
    globalThis.setInterval = (fn, ms) => { pulse = fn; return interval(fn, ms); };
    const hold = Promise.withResolvers();
    globalThis.fetch = () => hold.promise;
    const running = runSuite();
    const first = read();
    assert.equal(first.pid, process.pid);
    assert.ok(first.instanceId && first.startedAt && first.updatedAt >= first.startedAt);
    assert.equal(reports().lockAt, first.startedAt);
    await new Promise(resolve => setTimeout(resolve, 15));
    pulse();
    assert.ok(read().updatedAt > first.updatedAt);
    hold.resolve(Response.json({ healthy: false }));
    await running;
    assert.ok(!existsSync(file));
    assert.equal(reports().lockAt, null);
    assert.ok(reports().runs[0].finished);
    writeFileSync(file, '{"pi');
    utimesSync(file, new Date(old), new Date(old));
    await runSuite();
    assert.ok(!existsSync(file));
    const otherRun = runSuite();
    put(process.pid, Date.now());
    await otherRun;
    assert.equal(read().instanceId, 'other');
  });
});

test('P2-07: sandbox evaluation and Relay share one run and prevent overlapping automatic fingerprints', () => {
  isolatedHost(async () => {
    const { default: http } = await import('node:http');
    const { default: assert } = await import('node:assert/strict');
    const { once } = await import('node:events');
    const { DATA_DIR } = await import('./relay/config.mjs');
    const { createRelay } = await import('./relay/server.mjs');
    const { startCodexRelayPage } = await import('./service.mjs');
    const request = globalThis.fetch;
    const hold = Promise.withResolvers();
    const user = 'test@example.org';
    let jobs = 0;
    const relay = createRelay({ dataDir: DATA_DIR, autoTestEnabled: true,
      startTestImpl: async () => { jobs++; }, syncRestProxies: async () => ({ isolatedUsers: [] }) });
    const start = async server => {
      server.listen(0, '127.0.0.1');
      await once(server, 'listening');
      return 'http://127.0.0.1:' + server.address().port;
    };
    let base;
    globalThis.fetch = async (url, init) => {
      const path = new URL(url).pathname;
      if (path.endsWith('/accounts')) return Response.json({ data: [{ user, on: true, kind: 'account',
        provider: 'codex', pin: 'codex/test', models: ['gpt-6.3-astra'] }] });
      if (path.endsWith('/cards')) return Response.json({ data: [{ user, provider: 'codex',
        readAt: new Date().toISOString(), windows: [{ name: '7 days', used: 1 }] }] });
      if (path === '/stats' && relay.server.listening && init.signal && waiting) return hold.promise;
      if (path === '/evaluation' && init.method === 'POST') {
        assert.equal(init.headers.origin, new URL(url).origin);
        init.headers.origin = base;
      }
      return request(base + path, init);
    };
    let waiting = false;
    base = await start(relay.server);
    await relay.sync();
    const listen = http.Server.prototype.listen;
    http.Server.prototype.listen = function () { return listen.call(this, 0, '127.0.0.1'); };
    const { server } = startCodexRelayPage();
    await once(server, 'listening');
    const page = 'http://127.0.0.1:' + server.address().port;
    try {
      const html = await (await request(page)).text();
      const token = html.match(/name="relay-view" content="([^"]+)"/)[1];
      const post = () => request(page + '/evaluation', { method: 'POST', body: token,
        headers: { origin: 'null', 'content-type': 'text/plain' }, signal: AbortSignal.timeout(3000) });
      const stats = async () => (await request(base + '/stats')).json();
      await (await request(page + '/stats')).text();
      // Only the suite's capacity check should wait. Keep Relay discovery independent.
      const dispatch = globalThis.fetch;
      globalThis.fetch = (url, init) => {
        if (new URL(url).pathname === '/stats' && init?.redirect !== 'error') return request(base + '/stats');
        return dispatch(url, init);
      };
      waiting = true;
      const result = await post();
      assert.equal(result.status, 202);
      assert.deepEqual(await result.json(), { accepted: true });
      assert.equal((await stats()).evaluating, true);
      assert.equal((await (await request(page + '/evaluation')).json()).running, true);
      assert.equal((await post()).status, 409);
      await relay.maybeRunAutoLunaTest();
      assert.equal(jobs, 0);
      hold.resolve(Response.json({ healthy: false }));
      for (let i = 0; i < 20 && (await stats()).evaluating; i++) await new Promise(resolve => setImmediate(resolve));
      assert.equal((await stats()).evaluating, false);
      await relay.maybeRunAutoLunaTest();
      assert.equal(jobs, 1);
    } finally {
      hold.resolve(Response.json({ healthy: false }));
      await Promise.all([server, relay.server].map(s => new Promise(resolve => s.close(resolve))));
    }
  });
});

test('P2-08: concurrent page hosts share a single complete token and sandbox reads cannot authorize writes', () => {
  isolatedHost(async () => {
    const { default: http } = await import('node:http');
    const { default: assert } = await import('node:assert/strict');
    const { readFileSync, readdirSync, existsSync } = await import('node:fs');
    const { join } = await import('node:path');
    const { DATA_DIR } = await import('./relay/config.mjs');
    const { execFile } = await import('node:child_process');
    const { promisify } = await import('node:util');
    const dir = join(DATA_DIR, 'page');
    async function pageHost() {
      const { default: http } = await import('node:http');
      const { startCodexRelayPage } = await import('./service.mjs');
      const listen = http.Server.prototype.listen;
      http.Server.prototype.listen = function () { return listen.call(this, 0, '127.0.0.1'); };
      const { server } = startCodexRelayPage({ dataDir: process.argv[1] });
      await new Promise(resolve => server.once('listening', resolve));
      const html = await (await fetch('http://127.0.0.1:' + server.address().port)).text();
      console.log(html.match(/name="relay-view" content="([^"]+)"/)[1]);
      server.close();
    }
    const hosts = await Promise.all(Array.from({ length: 4 }, () => promisify(execFile)(process.execPath,
      ['--input-type=module', '-e', 'await (' + pageHost.toString() + ')()', dir])));
    const saved = readFileSync(join(dir, 'page-token.txt'), 'utf8');
    assert.match(saved, /^[a-f0-9-]{36}$/);
    assert.ok(hosts.every(h => h.stdout.trim() === saved));
    assert.deepEqual(readdirSync(dir), ['page-token.txt']);
    assert.equal(existsSync(join(DATA_DIR, 'page-token.txt')), false);
    const request = globalThis.fetch;
    globalThis.fetch = async () => Response.json({ service: 'magpie-relay' });
    const { startCodexRelayPage } = await import('./service.mjs');
    const listen = http.Server.prototype.listen;
    http.Server.prototype.listen = function () { return listen.call(this, 0, '127.0.0.1'); };
    const { server } = startCodexRelayPage({ dataDir: dir });
    await new Promise(resolve => server.once('listening', resolve));
    const base = 'http://127.0.0.1:' + server.address().port;
    try {
      const html = await (await request(base)).text();
      const read = html.match(/name="relay-read" content="([^"]+)"/)[1];
      assert.notEqual(read, saved);
      for (const view of [read, saved, 'wrong']) {
        const res = await request(base + '/stats?view=' + view, { headers: { origin: 'null' } });
        assert.equal(res.status, view === 'wrong' ? 403 : 200);
      }
      for (const token of [read, '0'.repeat(36), saved]) {
        const res = await request(base + '/test/auto?enabled=0', { method: 'POST', body: token,
          headers: { origin: 'null', 'content-type': 'text/plain' } });
        assert.equal(res.status, token === saved ? 200 : 403);
      }
    } finally { await new Promise(resolve => server.close(resolve)); }
  });
});

test('P2-09: restored hours drop invalid buckets, preserve only nonnegative safe fields and remain writable', () => {
  const hour = 500000;
  const row = { calls: 6, ok: '4', failed: 1.1, cancelled: -3, incomplete: null, observed: Infinity,
    mismatch: -Infinity, conflict: NaN, effort: Number.MAX_SAFE_INTEGER + 1, ms: -1, extra: 'bad' };
  const pool = new Pool({ now: () => hour * 3600000, restored: { __hours: {
    [hour]: row, [hour - 1]: [], [hour - 2]: null, [hour - 3]: 'bad', [hour + 1]: row,
    [hour - 168]: row, '0500000': row, '5e5': row, [hour - 167]: { calls: 2, ok: 2, ms: 10 }
  } } });
  const hours = pool.report().hours;
  assert.deepEqual(Object.entries(hours).map(([hour]) => hour), [String(hour - 167), String(hour)]);
  assert.deepEqual(hours[hour], { calls: 6, ok: 0, failed: 0, cancelled: 0, incomplete: 0,
    observed: 0, mismatch: 0, conflict: 0, effort: 0, ms: 0 });
  assert.equal(hours[hour - 167].ms, 10);
  pool.track('abcdef123456', { model: astraModel }, { status: 200 }, 22);
  assert.equal(pool.persist().__hours[hour].ms, 22);
  assert.equal(pool.persist().__hours[hour].calls, 7);
});

test('P2-09: hourly and weekly chart markup clamps hostile counters and never embeds their attributes', async () => {
  await withDashboard('', async ({ stats, get, tick }) => {
    stats.now = 500000 * 3600000;
    const hostile = '1" onmouseover="alert(1)';
    stats.hours = { 500000: { hour: hostile, calls: 4, ok: 200, failed: hostile, incomplete: -3, cancelled: 1e60 },
      499999: { calls: hostile, observed: hostile, ms: hostile } };
    await tick();
    for (const period of ['24', '168']) {
      get('period').value = period;
      get('period').onchange();
      const html = get('chart').innerHTML;
      assert.doesNotMatch(html, /onmouseover|NaN|Infinity|undefined|alert/);
      assert.match(html, /aria-label="[^"]+4 次/);
      assert.match(html, /title="[^"]+4 次/);
      const heights = [...html.matchAll(/style="height:([^%]+)%"/g)];
      assert.ok(heights.length >= (period === '24' ? 24 : 7));
      for (const [, value] of heights) assert.ok(Number(value) >= 0 && Number(value) <= 100);
    }
  });
});

test('P2-04: concurrent chunked management bodies share a bounded budget, then release it after errors', async () => {
  await withFingerprintRelay(async ({ restart }) => {
    const { server } = await restart();
    const open = [], done = [];
    try {
      for (let i = 0; i < 16; i++) {
        const received = once(server, 'request');
        const req = http.request({ host: '127.0.0.1', port: server.address().port, method: 'POST',
          path: '/test/auto', headers: { 'x-confirm-test': '1', 'content-type': 'application/json' } });
        open.push(req);
        done.push(once(req, 'response').then(([res]) => { res.resume(); return res.statusCode; }));
        req.write('{');
        await received;
      }
      const overflow = await relayPost(server, '/test/auto', '{"enabled":false}');
      assert.equal(overflow.status, 503);
      assert.equal((await overflow.json()).error.code, 'relay_full');
      for (const req of open) req.end();
      assert.ok((await Promise.all(done)).every(status => status === 400));
      assert.equal((await relayPost(server, '/test/auto', '{"enabled":false}')).status, 200);
    } finally {
      for (const req of open) req.destroy();
      await Promise.allSettled(done);
    }
  });
});

test('P2-06: missing, wrong-shaped and unreadable state are distinguished on restart', async () => {
  await withFingerprintRelay(async ({ dir, state, restart, stats }) => {
    const files = ['auto-test.json','tests.json','cooldown.json'].map(name => join(dir, name));
    state.options = { autoTestEnabled: undefined, cooldownFile: files[2], pool: undefined };
    await restart();
    const missing = await stats();
    assert.equal(missing.autoTest.loadError, '');
    assert.equal(missing.testsLoadError, '');
    assert.equal(missing.cooldownLoadError, '');
    for (const [i, sample] of [{enabled:'true'}, {tests:[null]}, []].entries()) writeFixture(files[i], sample);
    for (const kind of ['invalid', 'unreadable']) {
      if (kind === 'unreadable') for (const file of files) {
        renameSync(file, file + '.bad');
        mkdirSync(file);
      }
      await restart();
      const info = await stats();
      assert.equal(info.autoTest.enabled, false);
      assert.ok(info.autoTest.loadError && info.testsLoadError && info.cooldownLoadError);
    }
  });
});

test('P2-01: a cooling account cannot give a new or re-added account a backlog of turns', () => {
  const pool = new Pool();
  const accounts = ['cool', 'live', 'join'].map(user => makeAccount({ user, pin: 'codex/' + user }));
  const cards = accounts.map(({ user }) => makeCard({ user, readAt: Date.now(), short: 0 }));
  const ids = accounts.map(a => idOf(a.pin));
  const take = () => {
    const lease = pool.pick({ model: astraModel });
    pool.release(lease, { status: 200 });
    return lease.id;
  };
  pool.replace(accounts.slice(0, 2), cards);
  assert.equal(take(), ids[0]);
  pool.pause(ids[0], 60000);
  for (let round = 0; round < 2; round++) {
    pool.replace(accounts.slice(0, 2), cards);
    for (let i = 0; i < 50; i++) assert.equal(take(), ids[1]);
    pool.replace(accounts, cards);
    assert.equal(pool.metrics.get(ids[2]).finish, pool.metrics.get(ids[1]).finish);
    assert.equal(new Set([take(), take()]).size, 2);
  }
});

test('P2-05: a unique legacy prefix still resolves to its full fingerprint and rest targets', async () => {
  await withFingerprintRelay(async ({ restart, id }) => {
    const { server } = await restart();
    const response = await relayPost(server, '/test/luna', JSON.stringify({ id: id.slice(0, 6) }));
    assert.equal(response.status, 202);
    assert.equal((await response.json()).test.id, id);
  });
  await withRestRelay(async ({ post, id }) => {
    const short = id.slice(0, 6);
    assert.equal((await (await post('mark', {id: short})).json()).id, id);
    assert.equal((await (await post('release', {id: short, force: true, retest: false})).json()).id, id);
  });
});

test('P3-01: fallback is armed before a stuck Bridge, and retry uses the bounded redirect target', async () => {
  const script = new Script(readFileSync(new URL('../page/boot.js', import.meta.url), 'utf8'));
  const stuck = new Promise(() => {});
  const fallback = 'http://127.0.0.1:43726/';
  const custom = 'http://127.0.0.1:45123/';
  for (const [ready, options, service, expected] of [
    [stuck, stuck, '', fallback],
    [Promise.resolve(), stuck, '', fallback],
    [stuck, { pagePort: 45123 }, '', custom],
    [Promise.resolve(), { pagePort: 65536 }, '', fallback],
    [Promise.resolve(), { pagePort: 45123 }, 'http://localhost:45678/', 'http://localhost:45678/']
  ]) {
    const timers = new Map(), targets = [], paragraph = {};
    let button, now = 0;
    const run = script.runInNewContext({
      magpie: { ready, service, options: { get: () => options } },
      location: { replace: url => targets.push(url) },
      document: { body: { appendChild: node => { button = node; } },
        querySelector: tag => tag === 'p' ? paragraph : button,
        createElement: () => ({ style: {} }) },
      setTimeout(fn, ms) { timers.set(fn, now + ms); return fn; },
      clearTimeout(fn) { timers.delete(fn); }
    });
    assert.equal([...timers.values()][0], 4000);
    await nextTurn();
    for (let i = 0; timers.size && i < 4; i++) {
      const [fire, at] = [...timers].sort((a, b) => a[1] - b[1])[0];
      now = at;
      timers.delete(fire);
      if (at === 4000) assert.deepEqual(targets, [expected]);
      fire();
      await nextTurn();
    }
    assert.equal(now, 4000);
    assert.ok(paragraph.textContent.includes(expected));
    assert.equal(button.textContent, '重试连接');
    button.onclick();
    assert.deepEqual(targets, [expected, expected]);
    await run;
  }
});

function trafficPool({ now, save, pool = new Pool({ now, save }) }) {
  const accounts = ['one', 'two'].map(name => makeAccount({ pin: 'codex/' + name, user: name + '@example.org' }));
  const ids = accounts.map(a => idOf(a.pin));
  pool.replace(accounts, accounts.map(a => makeCard({ user: a.user, readAt: now() })));
  function send(index, result = { status: 200 }) {
    const lease = pool.pick({ model: astraModel, exclude: ids[1 - index] });
    pool.release(lease, result);
  }
  return { pool, ids, send };
}

test('P3-02: only complete successes light a lane for 15s even after 20 other events', async () => {
  let time = 100000;
  const { pool, ids, send } = trafficPool({ now: () => time });
  const account = () => pool.report().accounts.find(a => a.fullId === ids[0]);
  assert.equal(account().lastSuccessfulAt, 0);
  send(0, { status: 204 });
  const completed = time;
  for (const flag of ['failed', 'incomplete', 'observationError']) {
    time++;
    send(0, { status: 200, [flag]: true });
    assert.equal(account().lastSuccessfulAt, completed);
  }
  for (let i = 0; i < 25; i++) send(1);
  assert.equal(pool.report().history.length, 20);
  assert.ok(pool.report().history.every(e => e.fullId === ids[1]));
  await withDashboard('', async ({ stats, get, tick }) => {
    const glowing = () => get('fiber-stage').innerHTML.includes('class="fiber-lane afterglow" data-id="' + ids[0] + '"');
    time = completed + 14999;
    Object.assign(stats, pool.report());
    await tick();
    assert.equal(glowing(), true);
    time++;
    Object.assign(stats, pool.report());
    await tick();
    assert.equal(glowing(), false);
    send(0, { status: 200, failed: true });
    Object.assign(stats, pool.report());
    await tick();
    assert.equal(glowing(), false);
    send(0);
    Object.assign(stats, pool.report());
    stats.rest = [{ id: ids[0], remainingMs: 10000 }];
    await tick();
    assert.ok(!get('fiber-stage').innerHTML.includes(ids[0]));
  });
});

test('P3-03: SVG scoring consumes attributes in order, with XML whitespace and no leftovers', async () => {
  const { tasks } = await import('../relay/suite.mjs');
  const check = tasks.find(t => t.id === 'svg').check;
  const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 120">\n' +
    '<circle stroke="black" r="18" cy="80" cx="150" fill="none"/>' +
    '<line x1="10" y1="98" stroke="black" x2="190" y2="98" />' +
    '<circle cy="80" fill="none" r="18" cx="50" stroke="black"/></svg>';
  for (const gap of [' ', '\t', '\n', '\r', '\r\n  ']) {
    assert.equal(check(svg.replaceAll(/" (?=[a-zA-Z])/g, '"' + gap)), true);
  }
  for (const gap of ['', '\f', '\v', '\u00a0', ' ? ', ' r="18" ', ' extra="1" ']) {
    assert.equal(check(svg.replace('" r=', '"' + gap + 'r=')), false, JSON.stringify(gap));
  }
  for (const bad of [svg.replace('" y2=', '"y2='), svg.replace('" viewBox', '"viewBox'),
    svg.replace('x2="190"', 'x2="189"'), svg.replace('cx="150"', 'cx="50"'),
    svg.replace('><line', '>text<line'), svg.replace('</svg>', '<path/></svg>'), svg + 'junk']) {
    assert.equal(check(bad), false, bad);
  }
});

test('A2: job summaries reuse unchanged files, invalidate on either metadata field and evict deletions', async t => {
  const { utimesSync } = await import('node:fs');
  const dir = makeTempDir(), jobs = join(dir, 'jobs'), file = join(dir, 'rest.json');
  try {
    mkdirSync(jobs);
    const registry = new RestRegistry({ file, jobs });
    const user = 'cache@example.org';
    const write = (name, day, id, stamp) => {
      const path = join(jobs, name);
      writeFixture(path, { id, createdAt: '2026-09-0' + day + 'T00:00:00Z', results: [
        { state: 'completed', target: { model: astraModel, account: user },
          analysis: { prediction: 'gpt-5.6-luna', used_outputs: 3 } }
      ] });
      utimesSync(path, stamp, stamp);
    };
    write('a.json', 1, 'a', 100000);
    write('b.json', 2, 'b', 100000);
    const parse = t.mock.method(JSON, 'parse');
    const latest = () => registry.scanJobs().latest.get(user)?.job;
    assert.equal(latest(), 'b');
    assert.equal(latest(), 'b');
    assert.equal(parse.mock.callCount(), 2);
    write('a.json', 3, 'c', 100005); // same size
    assert.equal(latest(), 'c');
    write('a.json', 3, 'longer', 100005); // same mtime
    assert.equal(latest(), 'longer');
    assert.equal(parse.mock.callCount(), 4);
    rmSync(join(jobs, 'a.json'));
    assert.equal(latest(), 'b');
    write('a.json', 3, 'return', 100005); // same metadata as the removed file
    assert.equal(latest(), 'return');
    assert.equal(parse.mock.callCount(), 5);
    parse.mock.restore();
    registry.cleared.set(user, { at: '2026-01-01T00:00:00Z' });
    const now = Date.UTC(2026, 11, 21);
    const bad = join(jobs, 'a.json');
    rmSync(bad);
    mkdirSync(bad);
    assert.ok(Number.isNaN(registry.scanJobs().earliestCreatedAt));
    assert.equal(latest(), 'b');
    registry.enforce([], now);
    assert.equal(registry.cleared.size, 1);
    rmSync(bad, { recursive: true });
    writeFixture(bad, { state: 'queued' });
    for (let i = 0; i < 2; i++) {
      registry.enforce([], now);
      assert.equal(registry.cleared.size, 1);
    }
    rmSync(bad);
    registry.enforce([], now);
    assert.equal(registry.cleared.size, 0);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('A3: normal traffic batches on a bounded timer, critical changes flush the latest snapshot once', t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const writes = [], now = () => 3600000;
  const { pool, ids, send } = trafficPool({ now, save: state => writes.push(structuredClone(state)) });
  for (let i = 0; i < 30; i++) send(0);
  assert.equal(writes.length, 0);
  t.mock.timers.tick(900);
  send(1);
  t.mock.timers.tick(1100);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].__hours[1].ok, 31);
  send(0);
  send(1, { status: 429 });
  assert.equal(writes.length, 2);
  assert.equal(writes[1][ids[1]], now() + 30000);
  assert.equal(writes[1].__hours[1].ok, 32);
  send(0, { status: 529 });
  assert.equal(writes[2][ids[0]], now() + 60000);
  t.mock.timers.tick(5000);
  pool.flush();
  assert.equal(writes.length, 3);
  const other = trafficPool({ now, save: state => writes.push(structuredClone(state)) });
  const mismatch = { status: 200, quality: { bodyModel: 'other-model' } };
  for (let i = 0; i < 3; i++) other.send(0, mismatch);
  const key = ids[0] + ':gpt-6.3-astra';
  assert.equal(writes.at(-1).__evidenceV2[key].until, now() + 3600000);
  other.send(1, { status: 503, retryMs: 7777 });
  assert.equal(writes.at(-1).all, now() + 7777);
});

test('A3: flush and server close synchronously persist pending hours, damaged cooldown stays untouched', async () => {
  const dir = makeTempDir(), cooldownFile = join(dir, 'cooldown.json');
  try {
    const now = () => Date.now();
    const launch = () => createRelay({ rest: new RestRegistry({ file: join(dir, 'rest.json'), jobs: join(dir, 'jobs') }),
      cooldownFile, port: 0, autoTestEnabled: false, syncRestProxies: async () => ({}) });
    const { pool, server } = launch();
    const { send } = trafficPool({ pool, now });
    const saved = () => Object.values(JSON.parse(readFileSync(cooldownFile, 'utf8')).__hours).reduce((n, h) => n + h.ok, 0);
    send(0);
    assert.equal(existsSync(cooldownFile), false);
    pool.flush();
    assert.equal(saved(), 1);
    send(1);
    assert.equal(saved(), 1);
    const closed = once(server, 'close');
    server.close();
    await closed;
    assert.equal(saved(), 2);
    writeFileSync(cooldownFile, '{bad');
    const broken = launch();
    trafficPool({ pool: broken.pool, now }).send(0);
    broken.pool.flush();
    const stopped = once(broken.server, 'close');
    broken.server.close();
    await stopped;
    assert.equal(readFileSync(cooldownFile, 'utf8'), '{bad');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('A5: account cards use full IDs, update only changed content and release filtered nodes', async () => {
  await withDashboard('', async ({ stats, get, tick }) => {
    const ids = ['eeaa55000001', 'eeaa55000002'];
    stats.accounts = ids.map(fullId => ({ id: 'eeaa55', fullId, state: 'ready', short: 5, week: 10, readAt: 10000 }));
    get('filter').value = 'all';
    const container = get('pool');
    const cards = ids.map(id => {
      const fields = { details: { open: true }, summary: {}, '.read': {}, '.detail': {} };
      return {
        dataset: { id }, writes: 0, fields,
        querySelector: selector => fields[selector],
        set innerHTML(value) { this.writes++; this.html = value; },
        remove() { container.children.splice(container.children.indexOf(this), 1); }
      };
    });
    container.children.push(...cards);
    await tick();
    const handlers = cards.map(c => c.ondragstart);
    assert.deepEqual(cards.map(c => c.writes), [1, 1]);
    let scans = 0;
    container.children = new Proxy(container.children, {
      get(target, key) { if (key === Symbol.iterator) scans++; return target[key]; }
    });
    const previousRead = cards[0].fields['.read'].textContent;
    stats.accounts[0].readAt += 5000;
    stats.accounts[1].effortMismatches = 2;
    await tick();
    assert.equal(scans, 0);
    assert.deepEqual(cards.map(c => c.writes), [1, 2]);
    assert.equal(cards[0].ondragstart, handlers[0]);
    assert.notEqual(cards[0].fields['.read'].textContent, previousRead);
    assert.match(cards[1].fields['.detail'].textContent, /档位不同 2/);
    assert.match(cards[1].html, /<details open>/);
    stats.accounts[1].state = 'off';
    get('filter').value = 'enabled';
    await tick();
    assert.equal(container.children.length, 1);
    assert.equal(container.children[0], cards[0]);
  });
});

async function pollingPage(reply, storage = new Map()) {
  const page = readFileSync(new URL('../dashboard.html', import.meta.url), 'utf8');
  const script = new Script(page.match(/<script>([\s\S]*?)<\/script>/)[1]);
  const elements = new Map(), events = {};
  const get = id => {
    if (!elements.has(id)) elements.set(id, { dataset: {}, children: [], addEventListener() {}, querySelectorAll: () => [] });
    return elements.get(id);
  };
  const state = { get, reply, polls: 0, reloads: 0, paused: false, animations: 0 };
  const svg = { pauseAnimations() { state.paused = true; }, unpauseAnimations() { state.paused = false; } };
  get('fiber-stage').querySelector = () => svg;
  const reportsTab = { dataset: { tab: 'reports' }, setAttribute() {} };
  state.reportsTab = reportsTab;
  get('runSelect').replaceChildren = () => {};
  const document = { hidden: false, getElementById: get,
    querySelector: () => ({ content: 'mock' }), querySelectorAll: s => s === '[data-tab]' ? [reportsTab] : [],
    addEventListener(name, callback) { events[name] = callback; } };
  const sessionStorage = { getItem: key => storage.get(key) ?? null,
    setItem: (key, value) => storage.set(key, value), removeItem: key => storage.delete(key) };
  await script.runInNewContext({
    location: { href: 'http://127.0.0.1:43726/', reload() { state.reloads++; } },
    URL, AbortSignal, document, sessionStorage, Option: class {},
    window: { sessionStorage, matchMedia: () => ({ matches: false }), anime: { animate() { state.animations++; } } },
    clearTimeout() {}, setTimeout(fn, ms) { state.tick = fn; state.delay = ms; return fn; },
    fetch(...args) { state.polls++; return state.reply(...args); }
  });
  state.visible = async visible => {
    document.hidden = !visible;
    await events.visibilitychange();
    await nextTurn();
  };
  return state;
}

test('A6: hidden polling skips motion and SVG updates, foreground immediately reads a fresh snapshot', async () => {
  const stats = { service: 'magpie-relay', healthy: true, now: 100000, accounts: [{ id: 'sample', state: 'ready' }] };
  const page = await pollingPage(() => Response.json(stats));
  const stage = page.get('fiber-stage'), old = stage.innerHTML;
  const before = page.animations;
  await page.visible(false);
  assert.equal(page.paused, true);
  stats.accounts[0].active = 1;
  stats.history = [{ id: 'sample', time: stats.now, status: 200 }];
  await page.tick();
  assert.equal(stage.innerHTML, old);
  assert.equal(page.animations, before);
  assert.ok(page.delay >= 12000);
  const polls = page.polls;
  await page.visible(true);
  assert.equal(page.paused, false);
  assert.equal(page.polls, polls + 1);
  assert.equal(page.delay, 2500);
  assert.match(stage.innerHTML, /fiber-lane fast/);
});

test('A6: connection backoff is exponential and capped, one valid response restores 2.5s polling', async () => {
  const page = await pollingPage(() => { throw new Error('connection lost'); });
  assert.equal(page.delay, 5000);
  page.reply = () => Response.json({}, { status: 503 });
  for (const delay of [10000, 20000, 30000, 30000]) {
    await page.tick();
    assert.equal(page.delay, delay);
  }
  page.reply = () => Response.json({ service: 'magpie-relay', healthy: true, accounts: [] });
  await page.tick();
  assert.equal(page.delay, 2500);
  page.reply = () => Response.json({ service: 'wrong' });
  await page.tick();
  assert.equal(page.delay, 5000);
});

test('A6: refresh_page cannot loop across new documents or when session storage is blocked', async () => {
  const storage = new Map();
  const denied = () => Response.json({ error: 'refresh_page' }, { status: 403 });
  for (const expected of [1, 1, 0, 0]) {
    const page = await pollingPage(denied, storage);
    assert.equal(page.reloads, expected);
    if (!expected) assert.match(page.get('note').textContent, /手动刷新/);
  }
  await pollingPage(() => Response.json({ service: 'magpie-relay', healthy: true, accounts: [] }), storage);
  assert.equal((await pollingPage(denied, storage)).reloads, 1);
  const blocked = { get() { throw new Error('sandbox'); } };
  assert.equal((await pollingPage(denied, blocked)).reloads, 0);
});

test('A5: first empty snapshot replaces the loading message without repeated writes', async () => {
  await withDashboard('', async ({ get, tick }) => {
    const pool = get('pool');
    pool.firstElementChild = { textContent: '正在加载…' };
    let writes = 0;
    Object.defineProperty(pool, 'innerHTML', { set(html) {
      writes++;
      pool.firstElementChild = { textContent: html.replace(/<[^>]+>/g, '') };
    } });
    await tick();
    assert.equal(pool.firstElementChild.textContent, '当前筛选下没有账号');
    await tick();
    assert.equal(writes, 1);
  });
});

test('A3: real HTTP relay restart recovers pending successes and immediate cooldowns', async () => {
  await withFingerprintRelay(async ({ state, id, dir, restart, respond }) => {
    const cooldownFile = join(dir, 'cooldown.json');
    state.options = { autoTestEnabled: false, pool: undefined, cooldownFile };
    state.forward = res => res.end('{"id":"resp_batch3"}');
    await restart();
    assert.equal((await respond(false)).status, 200);
    assert.equal(existsSync(cooldownFile), false);
    const { pool } = await restart();
    const hour = Math.floor(state.now / 3600000);
    assert.equal(pool.report().hours[hour].ok, 1);
    state.forward = res => res.writeHead(529).end('{}');
    assert.equal((await respond(false)).status, 529);
    const disk = JSON.parse(readFileSync(cooldownFile, 'utf8'));
    assert.equal(disk[id], state.now + 60000);
    assert.equal(disk.__hours[hour].failed, 1);
    assert.equal((await restart()).pool.delay(id), 60000);
  });
});

const evalJob = { model: astraModel, reasoning: { effort: 'high' } };
const answerSse = Buffer.from('data: {"type":"response.output_text.delta","delta":"你好"}\n\ndata: {"type":"response.completed"}\n\n');

test('Review 01: a failed verdict is retried after restart and follows the user through a PIN change', async () => {
  await withFingerprintRelay(async ({ state, account, dir, manual, restart, stats }) => {
    state.options = { autoTestEnabled: false };
    const first = await restart();
    const blocked = join(dir, 'rest.json.' + process.pid + '.tmp');
    mkdirSync(blocked);
    state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
      analysis: { prediction: 'gpt-5.6-luna', used_outputs: 3 } }] };
    assert.equal((await manual()).status, 202);
    await first.pollLunaTests();
    assert.equal((await stats()).tests[0].error, 'rest_persist_failed');
    state.accounts = [{ ...account, pin: 'codex/returned' }];
    const relay = await restart();
    assert.equal((await stats()).accounts[0].state, 'off');
    assert.throws(() => relay.pool.pick({ model: astraModel }), { status: 503 });
    renameSync(blocked, blocked + '.old');
    await relay.sync();
    const id = idOf(state.accounts[0].pin);
    assert.equal(relay.rest.get(id).job, 'job-1');
    assert.equal((await stats()).restPersistError, '');
    assert.equal(state.posts, 1);
  });
});

for (const attempts of [1, 3]) {
  test('Review 01: Luna isolation survives failed persistence after ' + attempts + ' attempt(s)', async () => {
    await withFingerprintRelay(async ({ state, id, file, account, manual, restart, stats }) => {
      state.options = { autoTestEnabled: false };
      const relay = await restart();
      const { rest, pool, server } = relay;
      const original = rest.file;
      state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
        analysis: { prediction: 'gpt-5.6-luna', used_outputs: attempts === 1 ? 3 : 2 } }] };
      for (let i = 1; i < attempts; i++) {
        assert.equal((await manual()).status, 202);
        await relay.pollLunaTests();
      }
      assert.equal((await manual()).status, 202);
      writeFileSync(original, '{"records":[]}');
      rest.file = join(original, 'bad');
      const queued = pool.acquire({ model: astraModel }, AbortSignal.timeout(1500)).catch(e => e);
      assert.equal(pool.waiting.length, 1);
      await relay.pollLunaTests();
      assert.equal((await queued).status, 503);
      assert.equal(rest.get(id), null);
      assert.equal((await stats()).tests[0].error, 'rest_persist_failed');
      await relay.sync();
      assert.ok((await stats()).restPersistError);
      assert.throws(() => pool.pick({ model: astraModel }), { status: 503 });
      assert.equal((await manual()).status, 409);
      assert.equal(state.posts, attempts);
      if (attempts === 3) assert.equal(JSON.parse(readFileSync(file)).rounds[id].runs.length, 2);
      rest.file = original;
      await relay.sync();
      assert.equal(rest.get(id).job, 'job-' + attempts);
      if (attempts === 3) assert.equal(JSON.parse(readFileSync(file)).rounds[id], undefined);
      assert.equal((await stats()).restPersistError, '');
      assert.equal((await relayPost(server, '/rest/release', JSON.stringify({ id, force: true, retest: false }))).status, 200);
      assert.equal(pool.state(pool.entries.get(id)), 'ready');
    });
  });
}

test('Review 02: invalid UTF-8 in a username preserves the original blackhole through a PIN change', async () => {
  await withFingerprintRelay(async ({ dir, state, id, account, restart, stats }) => {
    const file = join(dir, 'rest.json');
    const proxy = join(dir, 'providers.json');
    const data = Buffer.from(JSON.stringify({ records: [{ id, user: account.user, restSince: new Date(state.now) }] }));
    data[data.indexOf(account.user)] = 0xff;
    assert.ok(JSON.parse(data.toString()).records[0].user.includes('\ufffd'));
    writeFileSync(file, data);
    const providers = [{ id: 'codex', accountProxies: { [account.user.toLowerCase()]: REST_BLACKHOLE_PROXY } }];
    writeFixture(proxy, providers);
    state.accounts = [{ ...account, pin: 'codex/changed' }];
    state.options = { syncRestProxies: syncMagpieRestProxies, configDir: dir };
    const relay = await restart();
    await relay.sync();
    const info = await stats();
    assert.equal(info.restLoadState, 'corrupt');
    assert.equal(info.accounts[0].state, 'off');
    assert.throws(() => relay.pool.pick({ model: astraModel }), { status: 503 });
    assert.deepEqual(readFileSync(file), data);
    assert.deepEqual(JSON.parse(readFileSync(proxy)), providers);
  });
});

test('Review 03: explicit 429/529 outrank generic SSE errors and drive cooldown and quota disable', async () => {
  for (const [httpStatus, status_code, expected] of [[200,429,429],[200,529,529],[429,529,429],[529,429,529]]) {
    const disabled = [];
    const now = Date.now();
    const pool = new Pool({ now: () => now, disableAccount: async a => disabled.push(a.id) });
    const a = makeAccount({ pin: 'codex/status', user: 'status@example.org' });
    pool.replace([a], [makeCard({ user: a.user, readAt: now })]);
    const lease = pool.pick({ model: astraModel });
    const monitor = new Monitor(httpStatus, {}, true);
    const event = { type: 'error', status_code, error: { code: 'invalid_request_error',
      message: 'out of its allowance', retry_after: 120 } };
    monitor.write(Buffer.from('data: ' + JSON.stringify(event) + '\n\n'));
    const result = monitor.finish();
    assert.equal(result.status, expected);
    pool.release(lease, result);
    await nextTurn();
    assert.equal(pool.delay(lease.id), 120000);
    assert.deepEqual(disabled, expected === 429 ? [lease.id] : []);
  }
});

test('Review 04: audio enum boundaries prevent isolation for bad payloads and mismatched quotes', async () => {
  for (const text of ["'input_audio_url'", '"input_audio_bad"', 'input_audio_bad', "'input_audio", "'input_audio\"", '"input_audio".data', 'input_audio.url']) {
    assert.equal(isAudioUnsupportedError('invalid_request_error', 'Invalid value: ' + text), false, text);
  }
  await withFingerprintRelay(async ({ state, stats, restart, respond }) => {
    await restart();
    const cases = [
      ["Invalid value: 'input_audio_url'.", 0],
      ['Invalid value: "input_audio".data', 0],
      ['Invalid value: input_audio.url', 0],
      ["Invalid value: 'foo' for audio track", 0],
      ["Invalid value: 'input_audio'", 1]
    ];
    for (const [message, expectedRejects] of cases) {
      state.forward = res => res.writeHead(400).end(JSON.stringify({ error: { code: 'invalid_request_error', message } }));
      assert.equal((await respond(true)).status, 400);
      const info = await stats();
      assert.equal(info.audioRejects, expectedRejects, message);
      assert.equal(info.audioVerifyHolds.length, expectedRejects, message);
      assert.equal(info.rest.length, 0, message);
    }
  });
});

test('Review 05: an unconfirmed reservation survives a second write failure and expires without replay', async () => {
  await withFingerprintRelay(async ({ dir, id, state, stats, restart, manual }) => {
    state.options = { autoTestEnabled: false };
    await restart();
    // Block the atomic write after the pre-POST reservation has already landed.
    const blocker = join(dir, 'tests.json.pending.' + process.pid + '.tmp');
    state.beforeCreate = () => mkdirSync(blocker);
    const response = await manual();
    assert.equal(response.status, 202);
    assert.match((await stats()).persistenceError, /tests_persist_failed/);
    const relay = await restart();
    assert.equal(relay.pool.pick({ model: astraModel }), undefined);
    assert.equal((await manual()).status, 409);
    renameSync(blocker, blocker + '.old');
    await relay.pollLunaTests();
    assert.equal((await stats()).tests[0].error, 'fingerprint_job_unconfirmed');
    assert.equal(relay.pool.reservations.get(id)?.jobId, null);
    state.now += 20 * 60000 + 1;
    await relay.sync();
    await relay.pollLunaTests();
    assert.equal(relay.pool.state(relay.pool.entries.get(id)), 'ready');
    assert.equal(state.posts, 1);
  });
});

test('Review 05: a rejected creation with no job ID cannot resurrect the pre-POST reservation', async () => {
  await withFingerprintRelay(async ({ state, manual, restart }) => {
    state.missingId = true;
    await restart();
    const res = await manual();
    assert.equal(res.status, 503);
    assert.equal((await res.json()).error.code, 'fingerprint_job_failed');
    const relay = await restart();
    assert.equal(relay.pool.reservations.size, 0);
    assert.equal(relay.getTests().length, 0);
  });
});

test('Review 05: failed tests.json publication keeps the job reserved across restart and retries without a second POST', async () => {
  await withFingerprintRelay(async ({ state, dir, account, id, restart, stats, manual }) => {
    const file = join(dir, 'tests.json');
    let relay = await restart();
    state.beforeCreate = () => mkdirSync(file);
    const created = await manual();
    assert.equal(created.status, 202);
    const receipt = await created.json();
    assert.equal(receipt.test.jobId, 'job-1');
    assert.match((await stats()).persistenceError, /tests_persist_failed/);
    assert.match(receipt.persistenceError, /tests_persist_failed/);
    assert.equal(relay.pool.pick({ model: astraModel }), undefined);
    assert.equal((await manual()).status, 409);
    relay = await restart();
    assert.equal(relay.pool.reservations.get(id)?.jobId, 'job-1');
    assert.equal(relay.pool.pick({ model: astraModel }), undefined);
    renameSync(file, file + '.blocked');
    await relay.pollLunaTests();
    assert.equal((await stats()).persistenceError, '');
    assert.equal(JSON.parse(readFileSync(file)).tests[0].jobId, 'job-1');
    relay = await restart();
    assert.equal(relay.pool.pick({ model: astraModel }), undefined);
    state.job = { state: 'completed', results: [{ target: { account: account.user },
      state: 'completed', analysis: { prediction: 'gpt-6.3-astra', used_outputs: 3 } }] };
    await relay.pollLunaTests();
    assert.equal(relay.pool.state(relay.pool.entries.get(id)), 'ready');
    assert.equal(state.posts, 1);
    assert.equal(JSON.parse(readFileSync(file)).tests[0].state, 'completed');
  });
});

test('Review 06: locked CLI suite never issues a question during manual or automatic fingerprinting', async () => {
  for (const mode of ['manual', 'auto', 'before-send']) {
    await withFingerprintRelay(async ({ state, dir, manual, restart, stats }) => {
      state.accounts.push(makeAccount({ pin: 'codex/idle', user: 'idle@example.org' }));
      const relay = await restart();
      if (mode === 'manual') assert.equal((await manual()).status, 202);
      if (mode === 'auto') await relay.maybeRunAutoLunaTest();
      const info = await stats();
      assert.equal(info.autoTest.running, mode !== 'before-send');
      assert.ok(info.accounts.some(a => a.state === 'ready'));
      const realFetch = globalThis.fetch;
      let sent = 0, checks = 0;
      const lock = join(dir, 'reports', 'evaluation.lock');
      globalThis.fetch = async url => {
        if (url.endsWith('/stats')) {
          checks++;
          assert.ok(existsSync(lock));
          return Response.json(checks === 1 ? info : { ...info, autoTest: { running: true } });
        }
        sent++;
        return new Response('', { status: 503 });
      };
      try {
        const result = await runSuite('relay', 'high', undefined, dir);
        assert.equal(sent, 0);
        assert.equal(result.stopped, 'test_running');
        assert.equal(result.results.length, 0);
        assert.equal(existsSync(lock), false);
      } finally { globalThis.fetch = realFetch; }
    });
  }
});

test('Review 07: retry hints across all envelope levels suppress 529 replay and use the longest valid delay', async () => {
  const error = { code: 'server_is_overloaded', retry_after: 5, headers: { 'Retry-After': '10' } };
  const response = { error, resets_in_seconds: 20, headers: { 'retry-after-ms': '30000' } };
  const event = { response, retry_after: 40, headers: { 'Retry-After': '50' } };
  const delay = () => {
    const monitor = new Monitor(200, {}, true);
    monitor.observe(event);
    return monitor.result.retryMs;
  };
  assert.equal(delay(), 50000);
  delete event.headers;
  assert.equal(delay(), 40000);
  event.retry_after = -1;
  assert.equal(delay(), 30000);
  delete response.headers;
  assert.equal(delay(), 20000);
  error.retry_after = 1e100;
  assert.equal(delay(), 86400000);
  await withFingerprintRelay(async ({ state, restart, respond }) => {
    state.accounts.push(makeAccount({ pin: 'codex/spare', user: 'spare@example.org' }));
    let calls = 0;
    state.forward = res => {
      calls++;
      res.writeHead(529).end('{"retry_after":120,"error":{"code":"server_is_overloaded"}}');
    };
    const { pool } = await restart();
    assert.equal((await respond(false)).status, 529);
    assert.equal(calls, 1);
    assert.equal(pool.delay(pool.history[0].fullId), 120000);
  });
});

test('Review 08: all indexed choices must finish cleanly before learning success or affinity', () => {
  const done = { index: 0, finish_reason: 'stop' }, open = { index: 1, finish_reason: null };
  const check = (events, stream, ok) => {
    const monitor = new Monitor(200, { 'openai-model': 'gpt-6.3-astra' }, stream);
    for (const event of events) {
      const data = JSON.stringify(event);
      monitor.write(Buffer.from(stream ? 'data: ' + data + '\n\n' : data));
    }
    if (stream) monitor.write(Buffer.from('data: [DONE]\n\n'));
    const result = monitor.finish();
    const pool = new Pool();
    const a = makeAccount({ pin: 'codex/multi', user: 'multi@example.org' });
    pool.replace([a], [makeCard({ user: a.user, readAt: Date.now() })]);
    const lease = pool.pick({ model: astraModel, session: 's' });
    pool.release(lease, result);
    const row = pool.report().accounts[0];
    assert.equal(row.ok, Number(ok), JSON.stringify(events));
    assert.equal(Boolean(row.lastSuccessfulAt), ok);
    assert.equal(pool.lookup('s'), ok ? lease.id : undefined);
    assert.equal(pool.quality.size, Number(ok));
  };
  for (const stream of [false, true]) {
    for (const reason of ['length', 'content_filter', null]) {
      check([{ choices: [done, { index: 1, finish_reason: reason }] }], stream, false);
    }
    check([{ type: 'response.completed', status: 'cancelled' }], stream, false);
  }
  check([{ status: 'cancelled', id: 'resp_x' }], false, false);
  check([{ choices: [done, open] }, { choices: [done] }], true, false);
  check([{ choices: [done, open] }, { choices: [{ index: 1, finish_reason: 'tool_calls' }] },
    { choices: [], usage: {} }], true, true);
});

test('Review 09: strict UTF-8 observation preserves wire bytes and excludes corrupt answers from grading', async () => {
  const start = answerSse.indexOf('你好');
  const broken = Buffer.from(answerSse);
  broken[start] = 0xff;
  const tail = Buffer.concat([answerSse, Buffer.from([0xe4, 0xbd])]);
  const headers = { 'content-type': 'text/event-stream' };
  const split = new ReadableStream({ start(controller) {
    controller.enqueue(answerSse.subarray(0, start + 1));
    controller.enqueue(answerSse.subarray(start + 1));
    controller.close();
  } });
  assert.equal((await evaluateResponse(new Response(split, { headers }), { check: s => s === '你好' }, evalJob)).pass, true);
  await withFingerprintRelay(async ({ state, restart, respond }) => {
    const { pool } = await restart();
    for (const bytes of [broken, tail]) {
      const monitor = new Monitor(200, headers, true);
      monitor.write(bytes);
      assert.equal(monitor.finish().observationError, true);
      state.forward = res => res.writeHead(200, headers).end(bytes);
      const wire = await respond(false);
      assert.equal(wire.status, 200);
      assert.deepEqual(Buffer.from(await wire.arrayBuffer()), bytes);
      const result = await evaluateResponse(new Response(bytes, { headers }), {
        check: () => assert.fail('corrupt response was graded')
      }, evalJob);
      assert.equal(result.pass, null);
      assert.equal(result.reason, 'incomplete');
      assert.equal(pool.report().accounts[0].ok, 0);
    }
  });
});

test('Review 10: a returning response owner cannot reset its clock below the live floor', () => {
  let now = Date.now();
  const pool = new Pool({ now: () => now });
  const accounts = ['prior', 'live'].map(user => makeAccount({ user, pin: 'codex/' + user }));
  pool.replace(accounts, accounts.map(a => makeCard({ user: a.user, readAt: now, short: 0 })));
  const parent = pool.pick({ model: astraModel });
  pool.release(parent, { status: 200, response: 'parent' });
  pool.pause(parent.id, 1000);
  for (let i = 0; i < 20; i++) pool.release(pool.pick({ model: astraModel }), { status: 200 });
  now += 1001;
  const continuation = pool.pick({ model: astraModel, previous: 'parent' });
  assert.equal(continuation.id, parent.id);
  pool.release(continuation, { status: 200 });
  const next = pool.pick({ model: astraModel });
  assert.notEqual(next.id, parent.id);
  pool.release(next, { status: 200 });
});

test('Review 10: cooldown expiry rejoins the live clock with or without a refresh and retains affinity', () => {
  for (const refresh of [false, true]) {
    let now = Date.now();
    const pool = new Pool({ now: () => now });
    const accounts = ['cool', 'live', 'new'].map(user => makeAccount({ user, pin: 'codex/' + user }));
    const cards = accounts.map(a => makeCard({ user: a.user, readAt: now, short: 0 }));
    const ids = accounts.map(a => idOf(a.pin));
    const take = session => {
      const lease = pool.pick({ model: astraModel, session });
      pool.release(lease, { status: 200 });
      return lease.id;
    };
    pool.replace(accounts.slice(0, 2), cards);
    assert.equal(take('owner'), ids[0]);
    pool.pause(ids[0], 1000);
    for (let i = 0; i < 30; i++) assert.equal(take(), ids[1]);
    now += 1001;
    if (refresh) pool.replace(accounts, cards);
    const counts = new Map();
    for (let i = 0; i < 60; i++) {
      const id = take();
      counts.set(id, (counts.get(id) || 0) + 1);
    }
    assert.deepEqual(ids.map(id => counts.get(id) || 0), refresh ? [20,20,20] : [30,30,0]);
    assert.equal(take('owner'), ids[0]);
    assert.equal(take('owner'), ids[0]);
  }
});

test('Review 11: sandbox can read refresh_page and offers manual refresh without storage', async () => {
  isolatedHost(async () => {
    const { default: http } = await import('node:http');
    const { default: assert } = await import('node:assert/strict');
    const { once } = await import('node:events');
    const { startCodexRelayPage } = await import('./service.mjs');
    const listen = http.Server.prototype.listen;
    http.Server.prototype.listen = function () { return listen.call(this, 0, '127.0.0.1'); };
    const { server } = startCodexRelayPage();
    await once(server, 'listening');
    const base = 'http://127.0.0.1:' + server.address().port;
    try {
      const denied = await fetch(base + '/stats?view=stale', { headers: { origin: 'null' } });
      assert.equal(denied.status, 403);
      assert.equal(denied.headers.get('access-control-allow-origin'), 'null');
      assert.deepEqual(await denied.json(), { error: 'refresh_page' });
      const cross = await fetch(base + '/stats?view=stale', { headers: { origin: 'https://example.org' } });
      assert.equal(cross.status, 403);
      assert.equal(cross.headers.has('access-control-allow-origin'), false);
      const write = await fetch(base + '/test/auto?enabled=0', { method: 'POST',
        headers: { origin: 'null', 'content-type': 'text/plain' }, body: '0'.repeat(36) });
      assert.equal(write.status, 403);
      assert.deepEqual(await write.json(), { error: 'confirmation_required' });
    } finally { await new Promise(resolve => server.close(resolve)); }
  });
  const page = await pollingPage(() => Response.json({ error: 'refresh_page' }, { status: 403 }),
    { get() { throw Error('sandbox'); } });
  assert.equal(page.reloads, 0);
  assert.match(page.get('note').textContent, /手动刷新/);
});

test('Review 12: a foreground click submits the displayed action even while the first fresh poll is blocked', async () => {
  for (const enabled of [true, false]) {
    const info = { service: 'magpie-relay', healthy: true, accounts: [], autoTest: { enabled } };
    const page = await pollingPage(() => Response.json(info));
    const button = page.get('auto-test-toggle');
    await page.visible(false);
    info.autoTest.enabled = !enabled;
    await page.tick();
    assert.equal(button.textContent, enabled ? '关闭自动' : '开启自动');
    const hold = Promise.withResolvers();
    const posts = [];
    let blocked = true;
    page.reply = (url, init) => {
      if (init.method === 'POST') {
        posts.push(url.searchParams.get('enabled'));
        return Response.json(info.autoTest);
      }
      return blocked ? hold.promise : Response.json(info);
    };
    const waking = page.visible(true);
    await nextTurn();
    const click = button.onclick();
    blocked = false;
    hold.resolve(Response.json(info));
    await Promise.all([waking, click]);
    assert.deepEqual(posts, [enabled ? '0' : '1']);
  }
});

test('Review 13: undecided three-way tie shows the individual prediction separately, Luna tie is decisive', async () => {
  await withDashboard('', async ({ stats, get, tick }) => {
    const id = 'aabbcc000011';
    stats.accounts = [{ id, state: 'ready', week: 2 }];
    const row = { id, state: 'completed', usedOutputs: 2, prediction: 'model-c' };
    stats.tests = [row];
    for (const first of ['model-a', 'gpt-5.6-luna']) {
      row.roundVerdict = decideRoundTopModel([first, 'model-b', 'model-c'].map(prediction => ({ prediction })));
      await tick();
      const html = get('luna-list').innerHTML;
      assert.match(html, /本次首位 model-c/);
      if (first === 'model-a') {
        assert.match(html, /<strong>未判定<\/strong>/);
        assert.doesNotMatch(html, /综合 3 次首位/);
      } else {
        assert.match(html, /<strong>gpt-5\.6-luna<\/strong>/);
        assert.match(html, /综合 3 次首位/);
      }
    }
  });
});

test('Review 14: a live lock in the default data directory cannot suppress fixture dispatch', () => {
  isolatedHost(async () => {
    const { default: assert } = await import('node:assert/strict');
    const { mkdirSync, writeFileSync } = await import('node:fs');
    const { DATA_DIR } = await import('./relay/config.mjs');
    const { RestRegistry } = await import('./relay/rest.mjs');
    const dir = join(DATA_DIR, 'fixture');
    mkdirSync(join(DATA_DIR, 'reports'));
    mkdirSync(dir);
    writeFileSync(join(DATA_DIR, 'reports', 'evaluation.lock'), JSON.stringify({ pid: process.pid, startedAt: Date.now() }));
    const user = 'fixture@example.org';
    globalThis.fetch = async url => Response.json({ data: [url.includes('accounts?')
      ? { provider: 'codex', kind: 'account', pin: 'codex/a', user, on: true, models: ['gpt-6.3-astra'] }
      : { provider: 'codex', user, readAt: new Date().toISOString(), windows: [{ name: '7 days', used: 1 }] }] });
    let calls = 0;
    const relay = createRelay({ rest: new RestRegistry({ file: join(dir, 'rest.json'), jobs: dir }),
      autoTestEnabled: true, startTestImpl: async () => { calls++; }, syncRestProxies: null });
    await relay.sync();
    await relay.maybeRunAutoLunaTest();
    assert.equal(calls, 1);
  }, "import { dirname, join } from 'node:path'; import { createRelay as createRelayImpl } from './relay/server.mjs'; " +
    createRelay.toString() + '\n');
});

test('Review 15: three concurrent repairers use only the committed page token', async () => {
  const { Worker } = await import('node:worker_threads');
  const dir = makeTempDir();
  const file = join(dir, 'page-token.txt');
  writeFileSync(file, 'truncated');
  // All hosts have read the same truncated file. Host 0 commits, host 1 stages
  // a superseded candidate, and host 2 loses the election before host 1 rechecks.
  async function host() {
    const { workerData: { gates, role, dir, service }, parentPort } = await import('node:worker_threads');
    const { default: fs } = await import('node:fs');
    const { default: http } = await import('node:http');
    const { syncBuiltinESMExports } = await import('node:module');
    const signal = n => { Atomics.add(gates, n, 1); Atomics.notify(gates, n); };
    function wait(n, count = 1) {
      for (;;) {
        const value = Atomics.load(gates, n);
        if (value >= count) return;
        if (Atomics.wait(gates, n, value, 5000) === 'timed-out') throw Error('barrier ' + n);
      }
    }
    const link = fs.linkSync;
    fs.linkSync = (src, dest) => {
      if (!dest.endsWith('.repair')) return link(src, dest);
      signal(0);
      wait(0, 3);
      if (role > 0) wait(role);
      link(src, dest);
      if (role === 1) { signal(2); wait(3); }
    };
    syncBuiltinESMExports();
    const listen = http.Server.prototype.listen;
    http.Server.prototype.listen = function () { return listen.call(this, 0, '127.0.0.1'); };
    const { startCodexRelayPage } = await import(service);
    const { server } = startCodexRelayPage({ dataDir: dir });
    await new Promise(resolve => server.once('listening', resolve));
    const html = await (await fetch('http://127.0.0.1:' + server.address().port)).text();
    if (role === 0) signal(1);
    if (role === 2) signal(3);
    parentPort.postMessage(html.match(/name="relay-view" content="([^"]+)"/)[1]);
    server.close();
  }
  const gates = new Int32Array(new SharedArrayBuffer(16));
  const service = new URL('../service.mjs', import.meta.url).href;
  const workers = [0,1,2].map(role => new Worker('(' + host.toString() + ')()', {
    eval: true, workerData: { gates, role, dir, service }
  }));
  try {
    const values = await Promise.all(workers.map(async worker => (await once(worker, 'message'))[0]));
    const saved = readFileSync(file, 'utf8');
    assert.match(saved, /^[a-f0-9-]{36}$/);
    assert.deepEqual(values, [saved, saved, saved]);
  } finally {
    await Promise.all(workers.map(worker => worker.terminate()));
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Review 16: colliding evaluation slots survive relay, grader, stored reports and dashboard aggregation', async () => {
  await withFingerprintRelay(async ({ state, dir, restart }) => {
    state.accounts = [735,2947].map(n => makeAccount({ pin: 'codex/collision-' + n, user: n + '@example.org' }));
    const ids = state.accounts.map(a => idOf(a.pin));
    assert.equal(ids[0].slice(0, 6), ids[1].slice(0, 6));
    assert.notEqual(ids[0], ids[1]);
    state.forward = res => res.writeHead(200, { 'content-type': 'text/event-stream' }).end(answerSse);
    const { server } = await restart();
    const results = [];
    for (const task of tasks.slice(0, 2)) {
      const wire = await relayPost(server, '/v1/responses', JSON.stringify(evalJob), { 'x-relay-evaluation': version });
      const result = await evaluateResponse(wire, { check: answer => answer === '你好' }, evalJob);
      assert.equal(result.status, 200);
      assert.equal(result.pass, true);
      results.push({ ...result, id: task.id });
    }
    assert.deepEqual(results.map(row => row.slot), ids);
    const folder = join(dir, 'reports');
    mkdirSync(folder);
    const data = { version, route: 'relay', started: state.now, finished: state.now + 1, results };
    writeFixture(join(folder, '1700000000001-abcdef12.json'), data);
    writeFixture(join(folder, '1700000000000-abcdef12.json'), { ...data,
      results: [{ id: tasks[0].id, slot: ids[0].slice(0, 6) }, { id: tasks[1].id, slot: 'abcdef0' }] });
    const report = reports(dir);
    assert.deepEqual(report.runs[0].results.slice(0, 2).map(row => row.slot), ids);
    assert.deepEqual(report.runs[1].results.slice(0, 2).map(row => row.slot), [ids[0].slice(0, 6), null]);
    const page = await pollingPage(url => Response.json(url.pathname === '/evaluation' ? report :
      { service: 'magpie-relay', healthy: true, accounts: [] }));
    page.reportsTab.onclick();
    await nextTurn();
    assert.match(page.get('verdict').textContent, /混合样本 · 2 个匿名账号/);
    for (const id of ids) assert.ok(page.get('tasks').innerHTML.includes(id));
  });
});

test('Review 17: relay and grader recognize mixed-case SSE media types with parameters', async () => {
  await withFingerprintRelay(async ({ state, restart, respond }) => {
    const { pool } = await restart();
    for (const type of ['text/event-stream', 'Text/Event-Stream; charset=utf-8']) {
      state.forward = res => res.writeHead(200, { 'content-type': type }).end(answerSse);
      const result = await evaluateResponse(await respond(false), { check: s => s === '你好' }, evalJob);
      assert.equal(result.pass, true);
    }
    assert.equal(pool.report().accounts[0].ok, 2);
  });
});

test('Review 18: queued and running jobs, evaluation and unavailable accounts disable buttons and both drag sources', async () => {
  await withDashboard('', async ({ stats, get, tick, posts }) => {
    const id = 'abcd12345678';
    const a = { id, state: 'ready', week: 2 };
    const card = { dataset: { id }, querySelector: () => ({}), removeAttribute() { delete this.dataset.account; } };
    get('filter').value = 'all';
    get('pool').children.push(card);
    stats.accounts = [a, { id: 'abcd12345679', state: 'ready', week: 2 }];
    async function check(disabled, runDisabled) {
      await tick();
      const html = get('luna-list').innerHTML.split('</article>')[0];
      assert.ok(html.includes('data-test="' + id + '"'));
      assert.equal(/data-test="[^"]+" disabled/.test(html), disabled, html);
      assert.equal(html.includes('draggable="true"'), !disabled);
      assert.equal(card.draggable, !disabled);
      assert.equal(typeof card.ondragstart === 'function', !disabled);
      assert.equal(get('run').disabled, runDisabled);
      if (disabled) {
        assert.doesNotMatch(html, /随时可测/);
        get('luna-drop').ondrop({ preventDefault() {}, dataTransfer: { getData: () => id } });
        assert.equal(posts.length, 0);
      }
    }
    await check(false, false);
    for (const state of ['off', 'busy', 'cooling', 'login', 'quota', 'unknown']) {
      a.state = state;
      await check(true, false);
    }
    a.state = 'ready';
    await check(false, false);
    stats.autoTest.running = true;
    await check(true, true);
    stats.autoTest.running = false;
    await check(false, false);
    stats.evaluating = true;
    await check(true, true);
    stats.evaluating = false;
    for (const state of ['queued', 'running']) {
      stats.tests = [{ id: 'abcd12345679', state }];
      await check(true, true);
    }
    stats.tests = [];
    await check(false, false);
  });
});

test('Review 19: page GET /evaluation reports a real Relay directory failure and recovers', () => {
  isolatedHost(async () => {
    const { default: http } = await import('node:http');
    const { default: assert } = await import('node:assert/strict');
    const { mkdirSync, writeFileSync, unlinkSync } = await import('node:fs');
    const { join } = await import('node:path');
    const { once } = await import('node:events');
    const listen = async server => {
      server.listen(0, '127.0.0.1');
      await once(server, 'listening');
      return server.address().port;
    };
    const close = server => new Promise(resolve => server.close(resolve));
    const probe = http.createServer();
    process.env.CODEX_RELAY_PORT = String(await listen(probe));
    const { createRelay, RELAY_PORT } = await import('./relay/server.mjs');
    const { startCodexRelayPage } = await import('./service.mjs');
    const dir = process.env.MAGPIE_RELAY_DATA_DIR;
    const reports = join(dir, 'reports');
    writeFileSync(reports, 'not a directory');
    const upstream = http.createServer((req, res) => res.end('{"data":[]}'));
    const relay = createRelay({ port: await listen(upstream), dataDir: dir, syncRestProxies: null });
    await close(probe);
    relay.server.listen(RELAY_PORT, '127.0.0.1');
    await once(relay.server, 'listening');
    const original = http.Server.prototype.listen;
    http.Server.prototype.listen = function () { return original.call(this, 0, '127.0.0.1'); };
    const { server } = startCodexRelayPage();
    await once(server, 'listening');
    try {
      const read = () => fetch('http://127.0.0.1:' + server.address().port + '/evaluation');
      const bad = await read();
      assert.equal(bad.status, 503);
      assert.deepEqual(await bad.json(), { error: 'reports_unavailable' });
      unlinkSync(reports);
      mkdirSync(reports);
      const recovered = await read();
      assert.equal(recovered.status, 200);
      assert.deepEqual((await recovered.json()).runs, []);
    } finally { await Promise.all([server, relay.server, upstream].map(close)); }
  });
});

for (const attempts of [1, 3]) {
  test('R2-01: a failed Luna verdict follows a unique workspace change after ' + attempts + ' attempt(s)', async () => {
    await withFingerprintRelay(async ({ state, account, dir, id, file, manual, restart, stats }) => {
      state.options = { autoTestEnabled: false };
      let relay = await restart();
      const blocked = join(dir, 'rest.json.' + process.pid + '.tmp');
      mkdirSync(blocked);
      state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
        analysis: { prediction: 'gpt-5.6-luna', used_outputs: attempts === 1 ? 3 : 2 } }] };
      for (let i = 0; i < attempts; i++) {
        assert.equal((await manual()).status, 202);
        await relay.pollLunaTests();
      }
      assert.equal((await stats()).tests[0].error, 'rest_persist_failed');
      const plus = makeAccount({ pin: 'codex/plus', user: 'p1@example.com · Plus' });
      const next = idOf(plus.pin);
      state.accounts = [plus];
      await relay.sync();
      assert.equal(relay.pool.state(relay.pool.entries.get(next)), 'off');
      relay = await restart();
      assert.throws(() => relay.pool.pick({ model: astraModel }), { status: 503 });
      renameSync(blocked, blocked + '.old');
      await relay.sync();
      assert.equal(relay.rest.get(next).job, 'job-' + attempts);
      assert.equal(relay.rest.get(id), null);
      assert.equal((await stats()).restPersistError, '');
      if (attempts === 3) assert.equal(JSON.parse(readFileSync(file)).rounds[id], undefined);
      assert.equal(state.posts, attempts);
    });
  });
}

test('R2-01: failed audio holds respect ambiguous workspaces and clear both PINs on manual release', async () => {
  await withFingerprintRelay(async ({ state, account, id, restart, stats, respond }) => {
    state.options = { autoTestEnabled: false };
    const relay = await restart();
    const { rest, server, pool, sync } = relay;
    const file = rest.file;
    writeFileSync(file, '{"records":[]}');
    rest.file = join(file, 'bad');
    state.forward = res => res.writeHead(400).end('{"error":{"code":"audio_not_supported"}}');
    assert.equal((await respond(true)).status, 400);
    for (let i = 0; i < 40; i++) { if ((await stats()).tests.some(t => t.jobId === 'job-1')) break; await nextTurn(); }
    assert.equal(state.posts, 1);
    state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
      analysis: { prediction: 'gpt-5.6-luna', used_outputs: 3 } }] };
    await relay.pollLunaTests();
    assert.ok((await stats()).restPersistError);
    const plus = makeAccount({ pin: 'codex/plus', user: 'p1@example.com · Plus' });
    const other = makeAccount({ pin: 'codex/pro', user: 'p1@example.com · Pro' });
    state.accounts = [plus, other];
    await sync();
    for (const a of state.accounts) assert.equal(pool.state(pool.entries.get(idOf(a.pin))), 'ready');
    const team = { ...account, pin: 'codex/team', user: account.user.toUpperCase() };
    const next = idOf(team.pin);
    state.accounts = [plus, team];
    await sync();
    assert.equal(pool.state(pool.entries.get(next)), 'off');
    assert.equal(pool.state(pool.entries.get(idOf(plus.pin))), 'ready');
    rest.file = file;
    const body = JSON.stringify({ id: next, force: true, retest: false });
    assert.equal((await relayPost(server, '/rest/mark', body)).status, 200);
    assert.equal((await relayPost(server, '/rest/release', body)).status, 200);
    assert.equal(pool.state(pool.entries.get(next)), 'ready');
    assert.equal((await stats()).restPersistError, '');
    state.accounts = [account];
    await sync();
    assert.equal(pool.state(pool.entries.get(id)), 'ready');
  });
});

test('R2-01: a rest-only refresh cannot reopen the old PIN while an audio hold moves by email', async () => {
  await withFingerprintRelay(async ({ state, account, restart, stats, respond }) => {
    state.options = { autoTestEnabled: false };
    const relay = await restart();
    const { rest, pool, sync, enforceRest } = relay;
    writeFileSync(rest.file, '{"records":[]}');
    rest.file = join(rest.file, 'blocked');
    state.forward = res => res.writeHead(400).end('{"error":{"code":"unsupported_audio"}}');
    assert.equal((await respond(true)).status, 400);
    for (let i = 0; i < 40; i++) { if ((await stats()).tests.some(t => t.jobId === 'job-1')) break; await nextTurn(); }
    assert.equal(state.posts, 1);
    state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
      analysis: { prediction: 'gpt-5.6-luna', used_outputs: 3 } }] };
    await relay.pollLunaTests();
    await sync();
    assert.equal(pool.report().accounts[0].state, 'off');
    const plus = makeAccount({ pin: 'codex/plus', user: 'p1@example.com · Plus' });
    state.accounts = [plus];
    await enforceRest();
    assert.throws(() => pool.pick({ model: astraModel }), { status: 503 });
    state.accounts = [account, plus];
    await sync();
    assert.equal(pool.state(pool.entries.get(idOf(plus.pin))), 'off');
    assert.equal(pool.state(pool.entries.get(idOf(account.pin))), 'ready');
  });
});

test('R2-02: SSE status and status_code on each layer override generic errors below HTTP throttles', async () => {
  for (const status of [429, 529]) {
    for (const field of ['status', 'status_code']) {
      for (const layer of ['event', 'response', 'error']) {
        const error = { code: 'invalid_request_error', message: 'out of its allowance', retry_after: 120 };
        const response = { error }, event = { type: 'error', response };
        ({ event, response, error })[layer][field] = status;
        const disabled = [], now = () => 1_700_000_000_000;
        const { pool } = trafficPool({ now, pool: new Pool({ now, disableAccount: async a => disabled.push(a.id) }) });
        const lease = pool.pick({ model: astraModel });
        const observe = httpStatus => {
          const monitor = new Monitor(httpStatus, {}, true);
          monitor.write(Buffer.from('data: ' + JSON.stringify(event) + '\n\n'));
          return monitor.finish();
        };
        const result = observe(200);
        assert.equal(result.status, status, layer + '.' + field);
        const httpStatus = status === 429 ? 529 : 429;
        assert.equal(observe(httpStatus).status, httpStatus);
        pool.release(lease, result);
        await nextTurn();
        assert.equal(pool.delay(lease.id), 120000);
        assert.deepEqual(disabled, status === 429 ? [lease.id] : []);
        assert.notEqual(pool.pick({ model: astraModel }).id, lease.id);
      }
    }
  }
});

test('R2-03: invalid input_audio fields do not isolate or change provider settings', async () => {
  await withFingerprintRelay(async ({ state, restart, stats, respond }) => {
    const changes = [];
    state.options = { disableAccount: async a => changes.push(a.id), syncRestProxies: async users => changes.push(users) };
    await restart();
    for (const path of ['input_audio.data', 'input_audio.url', 'input_audio.data must be nonempty', 'input_audio._key']) {
      state.forward = res => res.writeHead(400).end(JSON.stringify({ error: {
        code: 'invalid_request_error', message: 'Invalid value: ' + path } }));
      assert.equal((await respond(true)).status, 400);
      const info = await stats();
      assert.equal(info.audioRejects, 0, path);
      assert.equal(info.rest.length, 0);
      assert.equal(info.accounts[0].state, 'ready');
      assert.deepEqual(changes, []);
    }
    for (const value of ["'input_audio'", '"input_audio".', 'input_audio.', 'input_audio. Try text', 'input_audio.)']) {
      assert.equal(isAudioUnsupportedError('', 'Invalid value: ' + value), true, value);
    }
    assert.equal(isAudioUnsupportedError('', 'This model does not support input_audio'), true);
  });
});

for (const restored of ['rest', 'confirmed', 'unconfirmed']) {
  test('R2-04: the first empty cold snapshot preserves ' + restored + ' until a second observation', async () => {
    for (const returns of [true, false]) {
      await withFingerprintRelay(async ({ state, account, dir, id, manual, restart }) => {
        state.options = { autoTestEnabled: false };
        if (restored === 'rest') {
          const registry = new RestRegistry({ file: join(dir, 'rest.json'), jobs: join(dir, 'jobs') });
          registry.mark(id, account.user, {}, state.now - restDuration - 1);
        } else {
          writeFixture(join(dir, restored === 'confirmed' ? 'tests.json' : 'tests.json.pending'), { tests: [{
            id, user: account.user, jobId: restored === 'confirmed' ? 'job-1' : null,
            state: 'running', startedAt: new Date(state.now).toISOString()
          }] });
        }
        state.accounts = [];
        const { pool, rest, sync, enforceRest, getTests } = await restart();
        if (restored === 'rest') assert.equal(rest.get(id).missingSince, undefined);
        else {
          assert.equal(pool.reservations.size, 1);
          assert.equal(getTests()[0].state, 'running');
        }
        if (returns) {
          state.accounts = [account];
          await sync();
          assert.equal(pool.state(pool.entries.get(id)), restored === 'rest' ? 'off' : 'busy');
          assert.equal((await manual()).status, 409);
          assert.equal(state.posts, 0);
        } else {
          await enforceRest();
          if (restored === 'rest') assert.ok(rest.get(id).missingSince);
          else {
            assert.equal(pool.reservations.size, 0);
            assert.equal(getTests()[0].error, 'account_revoked');
          }
        }
      });
    }
  });
}

for (const failure of ['truncated', 'interrupted', 'timeout', 'no id']) {
  test('R2-05: ' + failure + ' after POST keeps the original reservation across restart', async t => {
    await withFingerprintRelay(async ({ state, id, dir, manual, restart }) => {
      state.options = { autoTestEnabled: false };
      let relay = await restart();
      const timeout = AbortSignal.timeout, abort = new AbortController();
      if (failure === 'timeout') {
        t.mock.method(AbortSignal, 'timeout', ms => ms === 10000 && !abort.signal.aborted ? abort.signal : timeout(ms));
      }
      state.createReply = res => {
        if (failure === 'timeout') return abort.abort(new DOMException('timeout', 'TimeoutError'));
        if (failure === 'no id') return res.writeHead(200).end('{}');
        res.writeHead(202, { 'content-type': 'application/json' });
        if (failure === 'truncated') return res.end('{"id":');
        res.write('{"id":');
        setImmediate(() => res.destroy());
      };
      const started = state.now;
      const result = await manual();
      assert.equal(result.status, failure === 'timeout' ? 504 : failure === 'no id' ? 503 : 502);
      assert.equal(relay.pool.reservations.size, 1);
      const pending = JSON.parse(readFileSync(join(dir, 'tests.json.pending'))).tests[0];
      assert.equal(pending.id, id);
      assert.equal(Date.parse(pending.startedAt), started);
      for (const reboot of [false, true]) {
        if (reboot) {
          state.now += 20 * 60000;
          relay = await restart();
        }
        await relay.pollLunaTests();
        assert.equal(relay.pool.reservations.get(id)?.error, 'fingerprint_job_unconfirmed');
        assert.equal(relay.pool.pick({ model: astraModel }), undefined);
        assert.equal((await manual()).status, 409);
        assert.equal(state.posts, 1);
      }
      state.now++;
      await relay.pollLunaTests();
      assert.equal(relay.pool.reservations.size, 0);
      assert.equal(relay.getTests()[0].error, 'fingerprint_job_timeout');
      state.createReply = null;
      assert.equal((await manual()).status, 202);
      assert.equal(state.posts, 2);
    });
  });
}

test('R2-06: queued JSON and errored choices cannot teach success, affinity, afterglow or quarantine', () => {
  const now = () => 1_700_000_000_000;
  function observe(events, stream) {
    const monitor = new Monitor(200, { 'openai-model': 'gpt-5.6-luna' }, stream);
    for (const event of events) {
      const data = JSON.stringify(event);
      monitor.write(Buffer.from(stream ? 'data: ' + data + '\n\n' : data));
    }
    return monitor.finish();
  }
  function check(event, stream) {
    const pool = new Pool({ now });
    const user = 'unsettled@example.org';
    pool.replace([makeAccount({ pin: 'codex/unsettled', user })], [makeCard({ user, readAt: now() })]);
    for (let i = 0; i < 3; i++) {
      const lease = pool.pick({ model: astraModel, session: 's' });
      const result = observe([{ id: 'resp_test', ...event }], stream);
      if (event.choices) assert.equal(result.failed, true);
      pool.release(lease, result);
    }
    const row = pool.report().accounts[0];
    assert.equal(row.ok, 0, JSON.stringify(event));
    assert.equal(row.state, 'ready');
    assert.equal(pool.lookup('s'), undefined);
    assert.equal(pool.lookup('resp_test'), undefined);
    assert.equal(pool.quality.size, 0);
    assert.equal(Boolean(row.lastSuccessfulAt), false);
    assert.equal([...pool.totals.values()][0].ok, 0);
  }
  for (const status of ['queued', 'in_progress']) {
    check({ status }, false);
    check({ response: { status } }, false);
  }
  for (const stream of [true, false]) {
    for (const choice of [{ finish_reason: 'error' }, { finish_reason: 'stop', error: { code: 'failed' } }]) {
      check({ choices: [{ finish_reason: 'stop' }, choice] }, stream);
    }
  }
  const done = observe([{ type: 'response.created', response: { status: 'queued' } },
    { type: 'response.in_progress', response: { status: 'in_progress' } },
    { type: 'response.completed', response: { status: 'completed' } }], true);
  assert.equal(done.status, 200);
  assert.ok(!done.incomplete && !done.failed);
});

for (const timing of ['before lookup', 'during lookup']) {
  test('R2-07: manual fingerprint checks availability ' + timing + ' and sends no POST', async () => {
    for (const reason of [429, 529, 'quota', 'sync']) {
      await withFingerprintRelay(async ({ state, account, id, manual, restart }) => {
        state.options = { autoTestEnabled: false };
        const { pool, sync } = await restart();
        const block = async () => {
          if (reason === 'sync') pool.markSyncFailed();
          else if (reason === 'quota') {
            state.cards = [makeCard({ user: account.user, readAt: state.now, short: 100 })];
            await sync();
          } else if (timing === 'before lookup') {
            pool.release(pool.pick({ model: astraModel }), { status: reason, retryMs: 120000 });
          } else pool.pause(id, 120000);
        };
        if (timing === 'before lookup') await block();
        else state.beforeToken = block;
        assert.equal((await manual()).status, 409, String(reason));
        assert.equal(state.posts, 0);
        assert.equal(pool.reservations.size, 0);
      });
    }
  });
}

test('R2-08: hosts recover a dead repair owner and a stale legacy link without serving the candidate', () => {
  isolatedHost(async () => {
    const { default: assert } = await import('node:assert/strict');
    const { spawnSync } = await import('node:child_process');
    const { default: fs, readFileSync, writeFileSync, existsSync, utimesSync, renameSync } = await import('node:fs');
    const { syncBuiltinESMExports } = await import('node:module');
    const { join } = await import('node:path');
    const { once } = await import('node:events');
    const { default: http } = await import('node:http');
    const listen = http.Server.prototype.listen;
    http.Server.prototype.listen = function () { return listen.call(this, 0, '127.0.0.1'); };
    const { DATA_DIR: dir } = await import('./relay/config.mjs');
    const file = join(dir, 'page-token.txt'), lock = file + '.repair';
    const candidate = '11111111-1111-1111-1111-111111111111';
    const committed = '22222222-2222-2222-2222-222222222222';
    let blocked = 0;
    fs.renameSync = (from, to) => {
      if (to === file && blocked > 0) {
        blocked--;
        throw Object.assign(new Error('file in use'), { code: 'EPERM' });
      }
      return renameSync(from, to);
    };
    syncBuiltinESMExports();
    for (const mode of ['dead', 'legacy', 'active']) {
      writeFileSync(file, 'truncated');
      if (mode === 'dead') {
        const child = spawnSync(process.execPath, ['--input-type=module', '-e',
          "import fs from 'node:fs'; import { syncBuiltinESMExports } from 'node:module';" +
          "const link = fs.linkSync; fs.linkSync = (src, dest) => { link(src, dest); if (dest.endsWith('.repair')) process.exit(71); };" +
          "syncBuiltinESMExports(); (await import('./service.mjs')).startCodexRelayPage()"
        ], { timeout: 3000 });
        assert.equal(child.status, 71);
        assert.equal(existsSync(lock), true);
      } else {
        writeFileSync(lock, candidate);
        if (mode === 'legacy') {
          utimesSync(lock, new Date(0), new Date(0));
          blocked = 2; // Both hosts must recover on a later page request.
        }
      }
      const hosts = [];
      try {
        for (let i = 0; i < 2; i++) {
          const { startCodexRelayPage } = await import('./service.mjs?' + mode + i);
          const { server } = startCodexRelayPage({ dataDir: dir });
          hosts.push(server);
          await once(server, 'listening');
        }
        const pages = hosts.map(server => fetch('http://127.0.0.1:' + server.address().port));
        if (mode === 'active') {
          assert.equal(readFileSync(file, 'utf8'), 'truncated');
          assert.equal(readFileSync(lock, 'utf8'), candidate);
          writeFileSync(lock, committed);
          renameSync(lock, file);
        }
        for (const page of await Promise.all(pages)) {
          assert.equal(page.status, 200, mode);
          const saved = readFileSync(file, 'utf8');
          assert.match(saved, /^[a-f0-9-]{36}$/);
          assert.equal((await page.text()).match(/name="relay-view" content="([^"]+)"/)[1], saved);
          if (mode === 'active') assert.equal(saved, committed);
          else assert.notEqual(saved, candidate);
        }
        assert.equal(existsSync(lock), false);
      } finally { await Promise.all(hosts.map(server => new Promise(resolve => server.close(resolve)))); }
    }
  });
});

test('UX-01: /rest/release and releaseReturning refresh only the released account and tolerate refresh failures', async () => {
  await withFingerprintRelay(async ({ state, account, id, restart }) => {
    const refreshed = [];
    const peer = makeAccount({ pin: 'codex/peer', user: 'peer@example.com · Team' });
    const peerId = idOf(peer.pin);
    state.accounts = [account, peer];
    state.options = {
      autoTestEnabled: false,
      refreshAccountQuota: async acc => {
        refreshed.push(acc.user);
        if (state.failRefresh) throw new Error('refresh_down');
      }
    };
    const { rest, server, sync } = await restart();
    rest.mark(id, account.user, { job: 'expired-job' }, state.now, 'luna');
    rest.mark(peerId, peer.user, { job: 'still-resting' }, state.now, 'luna');
    state.accounts = [peer];
    await sync();
    assert.ok(rest.get(id).missingSince);
    state.now += restDuration + 1000;
    rest.mark(peerId, peer.user, { job: 'still-resting' }, state.now, 'luna');
    state.accounts = [account, peer];
    await sync();
    assert.deepEqual(refreshed, [account.user]);

    refreshed.length = 0;
    rest.mark(id, account.user, { job: 'manual-release' }, state.now, 'luna');
    state.failRefresh = true;
    const res = await fetch('http://127.0.0.1:' + server.address().port + '/rest/release', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-confirm-release': '1' },
      body: JSON.stringify({ id, force: true, retest: false })
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.released, true);
    assert.equal(body.quotaRefreshed, false);
    assert.deepEqual(refreshed, [account.user]);
    assert.ok(rest.get(peerId));
  });
});

test('UX-02: /rest/release defaults retest=true across unknown->ready and testBusy, explicit false opts out', async () => {
  await withFingerprintRelay(async ({ state, account, id, restart, stats }) => {
    state.options = { autoTestEnabled: true };
    const { rest, server, sync, pollLunaTests } = await restart();
    rest.mark(id, account.user, { job: 'r1' }, state.now, 'luna');
    state.cards = [{ ...makeCard({ user: account.user, readAt: state.now }), windows: [] }];
    await sync();

    const release = body => fetch('http://127.0.0.1:' + server.address().port + '/rest/release', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-confirm-release': '1' },
      body: JSON.stringify(body)
    });
    const res1 = await release({ id, force: true });
    assert.equal(res1.status, 200);
    assert.equal((await res1.json()).retestQueued, true);
    for (let i = 0; i < 10; i++) await nextTurn();
    assert.equal(state.posts, 0);

    // Once quota card transitions unknown -> ready, delayed auto-test fires automatically.
    state.cards = [makeCard({ user: account.user, readAt: state.now })];
    await sync();
    for (let i = 0; i < 40; i++) { if ((await stats()).tests.some(t => t.jobId === 'job-1')) break; await nextTurn(); }
    assert.equal(state.posts, 1);

    // Complete that job, then verify explicit retest: false does not trigger a new test.
    state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
      analysis: { prediction: 'gpt-6.3-astra', used_outputs: 3 } }] };
    await pollLunaTests();
    rest.mark(id, account.user, { job: 'r2' }, state.now, 'luna');
    await sync();
    const res2 = await release({ id, force: true, retest: false });
    assert.equal(res2.status, 200);
    assert.equal((await res2.json()).retestQueued, false);
    for (let i = 0; i < 10; i++) await nextTurn();
    assert.equal(state.posts, 1);
  });
});

test('Revoked pool: captures card error, lapsed=true, and upstream 401 without shortening 48h luna', async () => {
  await withFingerprintRelay(async ({ state, account, id, restart, stats, respond }) => {
    state.options = { autoTestEnabled: false };
    const { rest, sync } = await restart();

    // 1. Quota card revoked error
    state.cards = [makeCard({ user: account.user, readAt: state.now, error: `${account.user}'s sign-in was revoked; sign in again` })];
    await sync();
    assert.equal(rest.get(id).kind, 'revoked');
    assert.equal((await stats()).revokedRestDurationMs, REVOKED_REST_MS);
    assert.equal(rest.remaining(id, state.now), REVOKED_REST_MS);
    assert.equal(rest.remaining(id, state.now + REVOKED_REST_MS + 1), 0);

    // 2. lapsed=true on account metadata
    rest.remove(id, { recordCleared: false });
    state.cards = [makeCard({ user: account.user, readAt: state.now })];
    state.accounts = [{ ...account, lapsed: true }];
    await sync();
    assert.equal(rest.get(id).kind, 'revoked');
    assert.equal(rest.get(id).reason, 'account_lapsed');

    // 3. Never shorten an existing 48h luna record to 5h revoked
    rest.mark(id, account.user, { prediction: 'gpt-5.6-luna', job: 'real-luna', usedOutputs: 3 }, state.now, 'luna');
    state.cards = [makeCard({ user: account.user, readAt: state.now, error: 'The vendor revoked this sign-in; sign in again' })];
    await sync();
    assert.equal(rest.get(id).kind, 'luna');
    assert.equal(rest.remaining(id, state.now), restDuration);

    // 4. Upstream 401 revoked captures cleanly and disk-failure recovery preserves kind='revoked'
    rest.remove(id, { recordCleared: false });
    state.accounts = [account];
    state.cards = [makeCard({ user: account.user, readAt: state.now })];
    await sync();
    const file = rest.file;
    writeFileSync(file, '{"records":[]}');
    rest.file = join(file, 'blocked');
    state.forward = res => res.writeHead(401).end(JSON.stringify({ error: { message: 'token_revoked: sign in again' } }));
    assert.equal((await respond(false)).status, 401);
    for (let i = 0; i < 10; i++) await nextTurn();
    assert.ok((await stats()).restPersistError);
    rest.file = file;
    await sync();
    assert.equal(rest.get(id).kind, 'revoked');
    assert.equal(rest.get(id).job, 'upstream-401');
    assert.equal((await stats()).restPersistError, '');
  });
});

test('Revoked pool: CODEX_RELAY_REVOKED_HOURS and dashboard dynamic revokedHours', async () => {
  const probe = spawnSync(process.execPath, ['--input-type=module', '-e',
    "import { REVOKED_REST_MS } from './relay/rest.mjs'; console.log(REVOKED_REST_MS);"
  ], { env: { ...process.env, CODEX_RELAY_REVOKED_HOURS: '9' }, encoding: 'utf8' });
  assert.equal(probe.status, 0);
  assert.equal(Number(probe.stdout.trim()), 9 * 3600_000);

  const html = readFileSync(fileURLToPath(new URL('../dashboard.html', import.meta.url)), 'utf8');
  const relayHtml = readFileSync(fileURLToPath(new URL('../relay/dashboard.html', import.meta.url)), 'utf8');
  assert.equal(createHash('sha256').update(html).digest('hex'), createHash('sha256').update(relayHtml).digest('hex'));
  assert.match(html, /const revokedHours=s\.revokedRestDurationMs\?Math\.round\(s\.revokedRestDurationMs\/3600000\):5;/);
  assert.match(html, /'已满 '\+hours\+' 小时 · 先点下方移出解除黑洞，再去 Magpie 重新登录'/);
  assert.match(html, /renderRestBucket\(revoked,\$\('revoked-list'\),tests,revokedHours,'revoked'\)/);
});

test('Audio verify-first: blocks immediately, settles luna with real jobId, clears hold on 3/3 astra, and falls back on failure', async () => {
  await withFingerprintRelay(async ({ state, account, id, restart, stats, respond }) => {
    state.options = { autoTestEnabled: false };
    const { rest, pool, pollLunaTests } = await restart();
    state.forward = res => res.writeHead(400).end('{"error":{"code":"audio_not_supported"}}');
    assert.equal((await respond(true)).status, 400);
    // Synchronously held without immediately blackholing into rest.json
    assert.equal((await stats()).audioVerifyHolds.length, 1);
    assert.equal(rest.get(id), null);
    assert.equal(pool.state(pool.entries.get(id)), 'off');
    for (let i = 0; i < 40; i++) {
      if ((await stats()).tests.some(t => t.jobId === 'job-1')) break;
      await nextTurn();
    }
    assert.equal(state.posts, 1);

    // Real 3/3 Astra clears hold and restores availability
    state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
      analysis: { prediction: 'gpt-6.3-astra', used_outputs: 3 } }] };
    await pollLunaTests();
    assert.equal((await stats()).audioVerifyHolds.length, 0);
    assert.equal(rest.get(id), null);
    assert.equal(pool.state(pool.entries.get(id)), 'ready');

    // Second audio error whose real test confirms luna records real jobId/usedOutputs
    assert.equal((await respond(true)).status, 400);
    for (let i = 0; i < 40; i++) {
      if ((await stats()).tests.some(t => t.jobId === 'job-2')) break;
      await nextTurn();
    }
    assert.equal(state.posts, 2);
    state.job = { state: 'completed', results: [{ state: 'completed', target: { account: account.user },
      analysis: { prediction: 'gpt-5.6-luna', used_outputs: 3 } }] };
    await pollLunaTests();
    const record = rest.get(id);
    assert.equal(record.kind, 'luna');
    assert.equal(record.job, 'job-2');
    assert.equal(record.usedOutputs, 3);
    assert.equal(record.prediction, 'gpt-5.6-luna');
    assert.equal((await stats()).audioVerifyHolds.length, 0);

    // Duplicate poll cannot alter the settled rest record
    await pollLunaTests();
    assert.equal(rest.get(id).job, 'job-2');

    // Unavailable fingerprint test falls back cleanly to audio-unsupported isolation
    rest.remove(id, { recordCleared: false });
    state.reject = true;
    const r2 = await restart();
    state.forward = res => res.writeHead(400).end('{"error":{"code":"audio_not_supported"}}');
    const res = await fetch('http://127.0.0.1:' + r2.server.address().port + '/v1/responses', {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer test' },
      body: JSON.stringify({ model: 'gpt-6.3-astra', input: [{ content: [{ type: 'input_audio', data: 'UklGRg==' }] }] })
    });
    assert.equal(res.status, 400);
    for (let i = 0; i < 20 && !r2.rest.get(id); i++) await nextTurn();
    assert.equal(r2.rest.get(id)?.kind, 'luna');
    assert.equal(r2.rest.get(id)?.job, 'audio-unsupported');
  });
});

test('Header stripping: drops chatgpt-account-id/cookie always and x-codex-turn-state only without affinity or on retry', async () => {
  await withFingerprintRelay(async ({ state, account, restart }) => {
    const seen = [];
    const peer = makeAccount({ pin: 'codex/peer', user: 'peer@example.com · Team' });
    state.accounts = [account, peer];
    state.options = { autoTestEnabled: false };
    state.forward = (res, req) => {
      seen.push({
        acct: req.headers['chatgpt-account-id'],
        cookie: req.headers.cookie,
        turn: req.headers['x-codex-turn-state']
      });
      if (seen.length === 2) {
        res.writeHead(529, { 'content-type': 'application/json' }).end('{"error":{"message":"overloaded"}}');
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ id: 'resp_h', model: 'gpt-6.3-astra', status: 'completed' }));
    };
    const { server } = await restart();
    const send = session => fetch('http://127.0.0.1:' + server.address().port + '/v1/responses', {
      method: 'POST',
      headers: {
        'content-type': 'application/json', authorization: 'Bearer test',
        'x-session-id': session, 'chatgpt-account-id': 'leak-acct',
        cookie: 'secret=1', 'x-codex-turn-state': 'turn-xyz'
      },
      body: JSON.stringify({ model: 'gpt-6.3-astra', input: 'hi' })
    });
    assert.equal((await send('sess-1')).status, 200); // attempt 0 without affinity
    assert.equal(seen[0].acct, undefined);
    assert.equal(seen[0].cookie, undefined);
    assert.equal(seen[0].turn, undefined);

    assert.equal((await send('sess-1')).status, 200); // attempt 0 affinity -> 529, then retry attempt 1
    assert.equal(seen[1].acct, undefined);
    assert.equal(seen[1].cookie, undefined);
    assert.equal(seen[1].turn, 'turn-xyz');
    assert.equal(seen[2].acct, undefined);
    assert.equal(seen[2].cookie, undefined);
    assert.equal(seen[2].turn, undefined);
  });
});

test('R3 edge cases: Pool.replace migrates reservation by unique user, failedMarks guards empty snapshot, string Choice error, and same-PID repair lease takeover', async () => {
  // R3-05: Pool.replace migrates reservation on unique user PIN change
  const now = () => 1_700_000_000_000;
  const pool = new Pool({ now });
  const a1 = makeAccount({ pin: 'codex/old-pin', user: 'Move@example.com · Team' });
  pool.replace([a1], [makeCard({ user: a1.user, readAt: now() })]);
  const resv = { id: idOf(a1.pin), user: a1.user, state: 'running' };
  assert.equal(pool.reserve(resv), true);
  const a2 = makeAccount({ pin: 'codex/new-pin', user: 'move@example.com · Team' });
  pool.replace([a2], [makeCard({ user: a2.user, readAt: now() })]);
  assert.equal(pool.reservations.get(idOf(a1.pin)), undefined);
  assert.equal(pool.reservations.get(idOf(a2.pin)), resv);
  assert.equal(resv.id, idOf(a2.pin));

  // R3-04: failedMarks preserves account history across transient empty snapshot
  await withFingerprintRelay(async ({ state, id, restart, stats, respond }) => {
    state.options = { autoTestEnabled: false };
    const { rest, sync } = await restart();
    const file = rest.file;
    writeFileSync(file, '{"records":[]}');
    rest.file = join(file, 'blocked');
    state.forward = res => res.writeHead(401).end(JSON.stringify({ error: { message: 'token_revoked: sign in again' } }));
    assert.equal((await respond(false)).status, 401);
    for (let i = 0; i < 10; i++) await nextTurn();
    assert.ok((await stats()).restPersistError);
    const prev = state.accounts;
    state.accounts = [];
    await sync();
    assert.equal((await stats()).accounts.length, 1); // transient empty snapshot ignored
    state.accounts = prev;
    rest.file = file;
    await sync();
    assert.equal(rest.get(id).kind, 'revoked');
  });

  // R3-06: string choice error fails observation and never teaches success
  const mon = new Monitor(200, { 'openai-model': 'gpt-6.3-astra' }, false);
  mon.write(Buffer.from(JSON.stringify({ id: 'resp_err', choices: [{ error: 'boom' }] })));
  assert.equal(mon.finish().failed, true);

  // R3-09: same-PID expired repair lease can be taken over cleanly
  isolatedHost(async () => {
    const { default: assert } = await import('node:assert/strict');
    const { readFileSync, writeFileSync, existsSync } = await import('node:fs');
    const { join } = await import('node:path');
    const { once } = await import('node:events');
    const { default: http } = await import('node:http');
    const listen = http.Server.prototype.listen;
    http.Server.prototype.listen = function () { return listen.call(this, 0, '127.0.0.1'); };
    const { DATA_DIR: dir } = await import('./relay/config.mjs');
    const file = join(dir, 'page-token.txt'), lock = file + '.repair';
    writeFileSync(file, 'bad');
    writeFileSync(lock, JSON.stringify({
      pid: process.pid, threadId: 99, instanceId: 'old-worker',
      createdAt: Date.now() - 60_000, updatedAt: Date.now() - 60_000
    }));
    const { startCodexRelayPage } = await import('./service.mjs?r309=' + Date.now());
    const { server } = startCodexRelayPage({ dataDir: dir });
    await once(server, 'listening');
    try {
      const page = await fetch('http://127.0.0.1:' + server.address().port);
      assert.equal(page.status, 200);
      const saved = readFileSync(file, 'utf8');
      assert.match(saved, /^[a-f0-9-]{36}$/);
      assert.notEqual(saved, 'dead-candidate');
      assert.equal(existsSync(lock), false);
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  });
});


test('Revoked pool release deadlock: pendingRelogin prevents immediate re-capture across syncs & restart until healthy login returns', async () => {
  await withFingerprintRelay(async ({ state, account, id, restart, stats }) => {
    const refreshed = [];
    const syncedProxies = [];
    state.options = {
      autoTestEnabled: true,
      refreshAccountQuota: async acc => { refreshed.push(acc.user); },
      syncRestProxies: async users => {
        syncedProxies.push([...users]);
        return { isolatedUsers: [...users] };
      }
    };
    const r1 = await restart();

    // 1. Account enters revoked pool due to expired login
    state.accounts = [{ ...account, lapsed: true }];
    state.cards = [makeCard({ user: account.user, readAt: state.now, error: `${account.user}'s sign-in has expired — add the account again to use it` })];
    await r1.sync();
    assert.equal(r1.rest.get(id)?.kind, 'revoked');
    assert.equal(syncedProxies.at(-1).length, 1);

    // 2. User clicks release -> blackhole removed, NO premature quota refresh, pendingRelogin persisted
    const res = await fetch('http://127.0.0.1:' + r1.server.address().port + '/rest/release', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-confirm-release': '1' },
      body: JSON.stringify({ id, force: true })
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.released, true);
    assert.equal(body.kind, 'revoked');
    assert.equal(body.pendingRelogin, true);
    assert.equal(body.quotaRefreshed, false);
    assert.deepEqual(refreshed, []);
    assert.equal(r1.rest.get(id), null);
    assert.equal(syncedProxies.at(-1).length, 0);
    assert.equal(r1.rest.isPendingRelogin(account.user), true);

    // 3. Repeated syncs while STILL lapsed / expired / transient proxy error must NOT re-capture or show quotaErrors
    await r1.sync();
    await r1.enforceRest();
    assert.equal(r1.rest.get(id), null);
    assert.equal(syncedProxies.at(-1).length, 0);
    assert.equal((await stats()).quotaErrors, 0);
    assert.equal(r1.pool.state(r1.pool.entries.get(id)), 'login');
    assert.equal((await stats()).accounts[0].pendingRelogin, true);

    state.accounts = [{ ...account, lapsed: false }];
    state.cards = [{ ...makeCard({ user: account.user, readAt: state.now, error: 'connect ECONNREFUSED 127.0.0.1:9' }), windows: [] }];
    await r1.sync();
    assert.equal(r1.rest.get(id), null);
    assert.equal(r1.rest.isPendingRelogin(account.user), true);
    assert.equal((await stats()).quotaErrors, 0);

    // 4. Persisted pendingRelogin survives relay restart
    const r2 = await restart();
    state.accounts = [{ ...account, lapsed: true }];
    state.cards = [makeCard({ user: account.user, readAt: state.now, error: `${account.user}'s sign-in has expired — add the account again to use it` })];
    await r2.sync();
    assert.equal(r2.rest.get(id), null);
    assert.equal(r2.rest.isPendingRelogin(account.user), true);

    // 5. Once user completes re-login in Magpie (healthy account + valid quota windows), grace clears & persisted retest fires immediately
    state.accounts = [{ ...account, lapsed: false }];
    state.cards = [makeCard({ user: account.user, readAt: state.now })];
    await r2.sync();
    await new Promise(r => setImmediate(r));
    assert.equal(r2.rest.isPendingRelogin(account.user), false);
    assert.ok(['ready', 'busy'].includes(r2.pool.state(r2.pool.entries.get(id))));

    // 6. A brand-new revocation AFTER recovery is captured cleanly again
    state.cards = [makeCard({ user: account.user, readAt: state.now, error: `${account.user}'s sign-in was revoked; sign in again` })];
    await r2.sync();
    assert.equal(r2.rest.get(id)?.kind, 'revoked');
  });
});

test('SM-01 + SM-04: restart recovers pending audioVerify hold and lost continuation rounds from tests.json', async () => {
  await withFingerprintRelay(async ({ dir, state, account, id, restart, stats }) => {
    const testsFile = join(dir, 'tests.json');
    const contFile = join(dir, 'continuations.json');
    const now = state.now;
    state.options = { dataDir: dir, configDir: dir, testsFile, autoTestFile: join(dir, 'auto-test.json') };

    // SM-01: pending audioVerify job survives restart and isolates on failed completion
    writeFileSync(testsFile, JSON.stringify({
      version: 1,
      tests: [{
        id, user: account.user, email: account.user, jobId: 'audio-job-restart',
        state: 'running', auto: true, audioVerify: true, startedAt: new Date(now - 60_000).toISOString(),
        finishedAt: null, prediction: null, usedOutputs: null
      }]
    }));
    const r1 = await restart();
    assert.equal(r1.pool.isRested({ id, user: account.user }), true);
    state.job = {
      id: 'audio-job-restart', state: 'failed', finishedAt: new Date(now).toISOString(),
      results: [{ target: { account: account.user }, state: 'failed', error: 'boom', samples: [] }]
    };
    await r1.pollLunaTests();
    for (let i = 0; i < 10; i++) await new Promise(r => setImmediate(r));
    assert.equal(r1.rest.get(id)?.kind, 'luna');
    assert.equal(r1.rest.get(id)?.job, 'audio-job-restart');

    // SM-04: missing continuations.json on restart reconstructs round from tests.json
    const contId = idOf('codex/sm04');
    const contUser = 'sm04@example.com · Team';
    rmSync(contFile, { force: true });
    writeFileSync(testsFile, JSON.stringify({
      version: 1,
      tests: [{
        id: contId, user: contUser, email: 'sm04@example.com', jobId: 'cont-job-1',
        state: 'completed', auto: true, startedAt: new Date(now - 20_000).toISOString(),
        finishedAt: new Date(now - 10_000).toISOString(), prediction: 'gpt-5.6-luna', usedOutputs: 2,
        totalSamples: 3, truncatedSamples: 1, continuation: { attempt: 1, maxAttempts: 3, pending: true }
      }]
    }));
    await restart();
    assert.equal(existsSync(contFile), true);
    const saved = JSON.parse(readFileSync(contFile, 'utf8'));
    assert.equal(saved.rounds?.[contId]?.runs?.length, 1);
    assert.equal(saved.rounds?.[contId]?.runs?.[0]?.jobId, 'cont-job-1');
    assert.equal((await stats()).persistenceError, '');
  });
});

test('SM-02: PIN rotation before audioVerify microtask migrates hold and sets audio_verify on nextId', async () => {
  await withFingerprintRelay(async ({ dir, state, account, respond, restart }) => {
    state.options = { dataDir: dir, configDir: dir, testsFile: join(dir, 'tests.json'), autoTestFile: join(dir, 'auto-test.json') };
    state.forward = res => {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'Audio input is not supported by this model.', code: 'invalid_value' } }));
    };
    const r = await restart();
    const nextAccount = { ...account, pin: 'codex/rotated-sm02' };
    const nextId = idOf(nextAccount.pin);
    await respond(true);
    // Rotate PIN immediately before queued microtask executes
    state.accounts = [nextAccount];
    state.cards = [makeCard({ user: nextAccount.user, readAt: state.now })];
    await r.sync();
    for (let i = 0; i < 12; i++) await new Promise(resolve => setImmediate(resolve));
    assert.ok(r.pool.entries.has(nextId));
    assert.ok(state.posts >= 1 || r.rest.get(nextId)?.kind === 'luna' || r.pool.isRested({ id: nextId, user: nextAccount.user }));
  });
});

test('SM-03: sole enabled account hitting 429 accountQuota with failing disable stays circuit-broken until backoff + fresh quota', async () => {
  let now = 1_700_000_000_000;
  let disableCalls = 0;
  const pool = new Pool({
    now: () => now,
    disableAccount: async () => {
      disableCalls++;
      throw Object.assign(new Error('cannot_disable_last'), { code: 'cannot_disable_last' });
    },
  });
  const acc = makeAccount({ pin: 'codex/sole', user: 'sole@example.com' });
  pool.replace([acc], [makeCard({ user: acc.user, readAt: now, short: 50 })]);

  const lease = pool.pick({ model: 'codex/gpt-6.3-astra' });
  pool.release(lease, { status: 429, accountQuota: true });
  await new Promise(r => setImmediate(r));
  assert.equal(disableCalls, 1);
  assert.equal(pool.entries.get(lease.id).enabled, false);

  // Even after 60s (> 30s default 429 cooldown), still circuit-broken locally with same stale quota
  now += 60_000;
  pool.replace([acc], [makeCard({ user: acc.user, readAt: now, short: 50 })]);
  assert.equal(pool.state(pool.entries.get(lease.id)), 'off');
  assert.equal(disableCalls, 1);

  // After 5m backoff + fresh healthy quota reading, circuit breaker lifts
  now += 5 * 60_000;
  pool.replace([acc], [makeCard({ user: acc.user, readAt: now, short: 10 })]);
  assert.equal(pool.state(pool.entries.get(lease.id)), 'ready');
});

test('SM-05: newlyJoinedIds and knownAccountIds persist in auto-test.json across restart', async () => {
  await withFingerprintRelay(async ({ dir, state, account, id, restart, stats }) => {
    const autoFile = join(dir, 'auto-test.json');
    state.options = {
      dataDir: dir, configDir: dir, testsFile: join(dir, 'tests.json'),
      autoTestFile: autoFile, autoTestEnabled: false
    };
    const r1 = await restart();
    await r1.sync();
    const acc2 = makeAccount({ pin: 'codex/new-sm05', user: 'new-sm05@example.com · Team' });
    const id2 = idOf(acc2.pin);
    state.accounts = [account, acc2];
    state.cards = [
      makeCard({ user: account.user, readAt: state.now }),
      makeCard({ user: acc2.user, readAt: state.now })
    ];
    await r1.sync();
    const saved = JSON.parse(readFileSync(autoFile, 'utf8'));
    assert.ok(saved.knownAccountIds.includes(id));
    assert.ok(saved.knownAccountIds.includes(id2));
    assert.ok(saved.newlyJoinedIds.includes(id2));

    await restart();
    const st = await stats();
    assert.ok(st.autoTest.pendingNewCount >= 1);
  });
});

test('SM-06 + SM-07: idempotent /rest/mark preserves markedAt and dashboard shows pendingRelogin badge', async () => {
  await withRestRelay(async ({ post, rest, id }) => {
    const r1 = await (await post('mark')).json();
    assert.equal(r1.marked, true);
    assert.equal(r1.alreadyMarked, false);
    const firstSince = rest.get(id).restSince;
    const r2 = await (await post('mark')).json();
    assert.equal(r2.marked, true);
    assert.equal(r2.alreadyMarked, true);
    assert.equal(rest.get(id).restSince, firstSince);
  });

  const html = readFileSync(join(process.cwd(), 'dashboard.html'), 'utf8');
  const relayHtml = readFileSync(join(process.cwd(), 'relay', 'dashboard.html'), 'utf8');
  assert.equal(html, relayHtml);
  assert.match(html, /a\.pendingRelogin\?pill\('等待重登','warn'\):''/);
  assert.match(html, /ambiguousRestIds/);
  assert.match(html, /data\.alreadyMarked/);
});
