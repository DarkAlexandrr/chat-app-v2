import test from 'node:test';
import assert from 'node:assert/strict';
import { Messaging } from '../src/messaging.js';

const accounts = ['00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000002'];
const group = '30000000-0000-4000-8000-000000000001';
const locks = { request: async (_name, work) => work() };
class MemoryVault {
  constructor() { this.records = new Map(); this.opened = false; }
  async exists() { return this.records.size > 0; }
  async create() { this.opened = true; }
  async open() { this.opened = true; }
  lock() { this.opened = false; }
  async read(key) { assert.ok(this.opened); return structuredClone(this.records.get(key) ?? null); }
  async write(key, value, expected) {
    assert.ok(this.opened);
    assert.equal(this.records.get(key)?.revision ?? 0, expected);
    const revision = expected + 1;
    this.records.set(key, structuredClone({ revision, value }));
    return revision;
  }
}

function service() {
  const devices = new Map(), packages = new Map(), events = [], preparations = new Map();
  let roster = [], initialized = false, version = 1, desiredAccounts = [...accounts];
  const snapshot = () => ({ group_id: group, cursor: events.length, epoch: events.at(-1)?.epoch ?? 0,
    initialized, roster_version: version, applied_version: events.at(-1)?.roster_version ?? 0,
    desired: desiredAccounts.map(a => devices.get(a)).filter(Boolean), roster, ready: devices.size === 2,
    status: !initialized ? 'uninitialized' : (events.at(-1)?.roster_version === version ? 'ok' : 'reconciliation_required') });
  let loseResponse = false, conflict = 0, ownPackage;
  const applicationHooks = [], initHooks = [], prepareHooks = [], preparationPackages = new Map();
  let prepares = 0, submissions = [];
  const api = account => async (path, body) => {
    if (path === 'crypto/device') {
      if (body) {
        const device = { account_id: account, ...body };
        devices.set(account, device);
        return device;
      }
      return devices.get(account) ?? null;
    }
    if (path === 'crypto/packages') {
      if (!body) return { packages: (packages.get(account) ?? []).filter(p => !p.burned && p.expires_at > Date.now() / 1000).map(p => ({ id: p.id, expires_at: p.expires_at })) };
      const pool = packages.get(account) ?? [];
      for (const p of body.packages) if (!pool.some(old => old.id === p.id)) pool.push({ ...devices.get(account), package_id: p.id, ...p });
      packages.set(account, pool);
      return null;
    }
    if (path.endsWith('/crypto')) return snapshot();
    if (path.endsWith('/prepare')) {
      prepares++;
      if (prepareHooks.length) await prepareHooks.shift()(account);
      preparations.set(body.operation_id, { account, version });
      let selected = [];
      if (!initialized) {
        const reserved = new Map(desiredAccounts.map(a => [a, packages.get(a).find(p => !p.burned)]));
        for (const p of reserved.values()) p.burned = true;
        preparationPackages.set(body.operation_id, reserved);
        selected = Array.from(reserved.values());
      }
      return { snapshot: snapshot(), packages: selected, expires_at: Math.floor(Date.now() / 1000) + 300 };
    }
    if (path.includes('/welcome?')) {
      const init = events[0];
      return { bytes: init.welcome, package_id: ownPackage.get(account).id, cursor: 1, epoch: 1, roster_version: 1, created_at: init.created_at, roster };
    }
    if (path.includes('/operations/')) {
      const event = events.find(e => e.operation_id === path.split('/').at(-1));
      if (!event) throw Object.assign(new Error('Not found'), { status: 404 });
      return event;
    }
    if (path.includes('/events?')) {
      const after = Number(path.split('=').at(-1));
      return { events: structuredClone(events.filter(e => e.cursor > after)), head: snapshot() };
    }
    if (path.endsWith('/events')) {
      submissions.push(structuredClone(body));
      const existing = events.find(e => e.operation_id === body.operation_id);
      if (existing) return structuredClone(existing);
      if (body.kind === 'application' && applicationHooks.length) await applicationHooks.shift()(account);
      if (body.kind === 'init' && initHooks.length) await initHooks.shift()(account);
      if (conflict || body.expected_cursor !== events.length) { if (conflict) conflict--; throw Object.assign(new Error('Conflict'), { status: 409 }); }
      if (body.kind === 'application') assert.deepEqual(body.roster, roster, 'applications carry exact installed roster');
      else {
        assert.deepEqual(preparations.get(body.operation_id), { account, version }, 'commit must own a preparation lease for the same operation ID/version');
        assert.deepEqual(body.roster.map(p => p.account_id).sort(), [...desiredAccounts].sort());
      }
      const event = { ...body, cursor: events.length + 1, epoch: body.kind === 'application' ? body.expected_epoch : body.expected_epoch + 1, created_at: new Date().toISOString() };
      events.push(event);
      if (body.kind === 'init') ownPackage = preparationPackages.get(body.operation_id);
      if (body.kind !== 'application') { roster = body.roster; initialized = true; }
      if (loseResponse) { loseResponse = false; throw new Error('Network timeout after acceptance'); }
      return structuredClone(event);
    }
    throw new Error(`Unhandled mock route ${path}`);
  };
  return { api, events, remove(account) { desiredAccounts = desiredAccounts.filter(a => a !== account); version++; },
    loseNextResponse() { loseResponse = true; }, rejectNext(count = 1) { conflict = count; },
    beforeApplication(work) { applicationHooks.push(work); }, beforeInit(work) { initHooks.push(work); }, beforePrepare(work) { prepareHooks.push(work); },
    get prepares() { return prepares; }, get submissions() { return submissions; } };
}

test('durable delivery: offline Welcome, lost accepted response, retry and reload', async () => {
  const server = service(), vaultA = new MemoryVault(), vaultB = new MemoryVault();
  const alice = new Messaging(server.api(accounts[0]), { vault: vaultA, locks });
  const bob = new Messaging(server.api(accounts[1]), { vault: vaultB, locks });
  await alice.unlock(accounts[0], 'separate local passphrase', true);
  await bob.unlock(accounts[1], 'another local passphrase', true);
  bob.lock();
  assert.equal((await alice.initialize(group)).status, 'ready');
  server.loseNextResponse();
  await assert.rejects(() => alice.send(group, 'Offline encrypted hello'), /timeout/);
  assert.ok(vaultA.records.get(group).value.outbox);
  assert.equal(server.events.length, 2);
  assert.equal((await alice.sync(group)).messages[0].status, 'sent');
  assert.equal(server.events.length, 2, 'retry is not a duplicate send');
  await bob.unlock(accounts[1], 'another local passphrase');
  assert.equal((await bob.sync(group)).messages[0].text, 'Offline encrypted hello');
  await bob.send(group, 'Reply after joining');
  assert.equal((await alice.sync(group)).messages.at(-1).text, 'Reply after joining');
  alice.lock();
  await alice.unlock(accounts[0], 'separate local passphrase');
  assert.equal((await alice.sync(group)).messages.length, 2);
  server.rejectNext();
  await alice.send(group, 'Retried after definitive rejection');
  assert.equal(vaultA.records.get(group).value.burns, 1);
  await alice.send(group, 'Fresh generation after rejection');
  assert.equal((await bob.sync(group)).messages.at(-1).text, 'Fresh generation after rejection');
  server.remove(accounts[1]);
  assert.equal((await alice.sync(group)).status, 'membership');
  assert.equal((await alice.reconcile(group)).status, 'ready');
  assert.equal(server.events.at(-1).kind, 'commit');
  assert.equal(server.events.at(-1).roster_version, 2);
  await alice.send(group, 'After removal reconciliation');
  assert.equal(server.events.at(-1).roster.length, 1);
});

async function peers() {
  const server = service(), vaultA = new MemoryVault(), vaultB = new MemoryVault();
  // Fail immediately on nested group locking rather than silently accepting a
  // pattern that deadlocks with real Web Locks.
  const held = new Set();
  const strictLocks = { request: async (name, work) => {
    assert.ok(!held.has(name), `nested lock: ${name}`);
    held.add(name);
    try { return await work(); } finally { held.delete(name); }
  } };
  const alice = new Messaging(server.api(accounts[0]), { vault: vaultA, locks: strictLocks });
  const bob = new Messaging(server.api(accounts[1]), { vault: vaultB, locks: strictLocks });
  await alice.unlock(accounts[0], 'alice', true);
  await bob.unlock(accounts[1], 'bob', true);
  return { server, alice, bob, vaultA, vaultB };
}

test('local decrypted history older than 14 days is pruned on sync', async () => {
  const { alice, bob, vaultA } = await peers();
  await alice.ensureReady(group);
  await bob.ensureReady(group);
  await alice.send(group, 'expired message');
  assert.equal(vaultA.records.get(group).value.messages.length, 1);
  vaultA.records.get(group).value.messages[0].created_at = new Date(Date.now() - 15 * 24 * 60 * 60 * 1000).toISOString();
  const result = await alice.sync(group);
  assert.equal(result.messages.length, 0);
  assert.equal(vaultA.records.get(group).value.messages.length, 0);
});

test('readiness joins actual peer initialization that wins between snapshot and prepare', async () => {
  const { server, alice, bob, vaultA } = await peers();
  server.beforePrepare(async () => { assert.equal((await bob.ensureReady(group)).status, 'ready'); });
  assert.equal((await alice.ensureReady(group)).status, 'ready');
  assert.equal(server.events.length, 1);
  assert.equal(server.submissions.filter(e => e.kind === 'init').length, 1);
  assert.ok(!vaultA.records.get(group).value.outbox);
  await alice.send(group, 'Joined winner');
  assert.equal((await bob.sync(group)).messages.at(-1).text, 'Joined winner');
});

test('readiness retries prepare lease conflicts within its bounded budget', async () => {
  const { server, alice, bob } = await peers();
  server.beforePrepare(async () => { throw Object.assign(new Error('Lease busy'), { status: 409 }); });
  assert.equal((await alice.ensureReady(group)).status, 'ready');
  assert.equal(server.prepares, 2);
  await bob.send(group, 'Ready automatically');
  assert.equal((await alice.sync(group)).messages.at(-1).text, 'Ready automatically');
  server.remove(accounts[1]);
  assert.equal((await alice.ensureReady(group)).status, 'ready');
  assert.equal(server.events.at(-1).kind, 'commit');
});

test('readiness exhaustion retains no tentative group and can subsequently recover', async () => {
  const { server, alice, vaultA } = await peers();
  for (let i = 0; i < 3; i++) server.beforePrepare(async () => { throw Object.assign(new Error('Lease busy'), { status: 409 }); });
  assert.equal((await alice.ensureReady(group)).status, 'initializing');
  assert.equal(server.prepares, 3);
  assert.equal(vaultA.records.has(group), false);
  assert.equal(server.events.length, 0);
  assert.equal((await alice.ensureReady(group)).status, 'ready');
});

test('fresh send retries catch up real peer ciphertext and preserve both ratchets', async () => {
  const { server, alice, bob, vaultA } = await peers();
  await alice.ensureReady(group);
  await bob.ensureReady(group);
  server.beforeApplication(async () => { await bob.send(group, 'Peer wins cursor'); });
  const sent = await alice.send(group, 'Retry original plaintext');
  assert.equal(sent.status, 'ready');
  assert.deepEqual(sent.messages.map(m => m.text), ['Peer wins cursor', 'Retry original plaintext']);
  const attempts = server.submissions.filter(e => e.kind === 'application' && e.device_id === alice.device.deviceId);
  assert.equal(attempts.length, 2);
  assert.notEqual(attempts[0].operation_id, attempts[1].operation_id);
  assert.notEqual(attempts[0].bytes, attempts[1].bytes);
  assert.equal(vaultA.records.get(group).value.burns, 1);
  assert.deepEqual((await bob.sync(group)).messages.map(m => m.text), ['Peer wins cursor', 'Retry original plaintext']);
  await bob.send(group, 'Peer after burned generation');
  await alice.send(group, 'Local after burned generation');
  assert.equal((await bob.sync(group)).messages.at(-1).text, 'Local after burned generation');
});

test('send exhaustion returns verified readiness and durable burned generations, not pending plaintext', async () => {
  const { server, alice, bob, vaultA } = await peers();
  await alice.ensureReady(group);
  server.rejectNext(3);
  await assert.rejects(alice.send(group, 'Draft remains with caller'), error => {
    assert.equal(error.code, 'SEND_REJECTED');
    assert.equal(error.result.status, 'ready');
    assert.deepEqual(error.result.messages, []);
    return true;
  });
  const record = vaultA.records.get(group).value;
  assert.equal(record.burns, 3);
  assert.equal(record.outbox, null);
  assert.deepEqual(record.messages, []);
  const attempts = server.submissions.filter(e => e.kind === 'application');
  assert.equal(attempts.length, 3);
  assert.equal(new Set(attempts.map(e => e.operation_id)).size, 3);
  assert.equal(new Set(attempts.map(e => e.bytes)).size, 3);
  await alice.send(group, 'After exhaustion');
  assert.equal((await bob.sync(group)).messages.at(-1).text, 'After exhaustion');
});

test('lost acknowledgement after fresh retry retains exactly those bytes until resolution', async () => {
  const { server, alice, bob, vaultA } = await peers();
  await alice.ensureReady(group);
  await bob.ensureReady(group);
  server.beforeApplication(async () => {
    await bob.send(group, 'Cursor competitor');
    server.loseNextResponse();
  });
  await assert.rejects(alice.send(group, 'Ack ambiguous'), /timeout/);
  const pending = structuredClone(vaultA.records.get(group).value.outbox.request);
  assert.equal(vaultA.records.get(group).value.burns, 1);
  assert.equal(server.submissions.filter(e => e.kind === 'application' && e.device_id === alice.device.deviceId).length, 2);
  assert.equal((await alice.ensureReady(group)).status, 'ready');
  assert.deepEqual(server.submissions.at(-1), pending);
  assert.equal(server.events.filter(e => e.operation_id === pending.operation_id).length, 1);
  assert.equal((await bob.sync(group)).messages.at(-1).text, 'Ack ambiguous');
});

test('peer wins initialization CAS after tentative state is durable; loser joins without accepted local state', async () => {
  const { server, alice, bob, vaultA } = await peers();
  server.beforeInit(async () => {
    assert.ok(vaultA.records.get(group).value.outbox, 'tentative initialization is durable before submission');
    await bob.ensureReady(group);
  });
  assert.equal((await alice.ensureReady(group)).status, 'ready');
  assert.equal(server.events.length, 1);
  assert.equal(server.events[0].device_id, bob.device.deviceId);
  assert.equal(vaultA.records.get(group).value.abandoned, undefined);
  assert.equal(vaultA.records.get(group).value.outbox, null);
  await alice.send(group, 'Loser joined accepted group');
  assert.equal((await bob.sync(group)).messages.at(-1).text, 'Loser joined accepted group');
});
