import test from 'node:test';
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
import { RestRegistry, hasSufficientLunaEvidence, isStrongPartialLuna, topModelOf, hasFullSamples, decideRoundTopModel, idOf } from '../relay/rest.mjs';
import { Pool, snapshot, deduplicateCodexCards } from '../relay/pool.mjs';
import { prepare, Monitor, isAudioUnsupportedError } from '../relay/protocol.mjs';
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
    autoTestEnabled: false, autoTestFile: join(dir, 'auto-test.json'),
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
    if (req.url === '/') {
      await state.beforeToken?.();
      return res.end('<script>window.__FINGERPRINT__={"token":"mock"}</script>');
    }
    if (req.method === 'POST' && req.url === '/api/jobs') {
      state.posts++;
      await state.beforeCreate?.();
      if (state.reject) res.statusCode = 503;
      return send({ id: 'job-' + state.posts });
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
      syncRestProxies: async users => ({ isolatedUsers: users })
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
    await run({ state, account, id, file, dir, manual, stats, restart });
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
      dataset: {}, children: [], querySelectorAll: () => [], addEventListener() {}, focus() {}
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
