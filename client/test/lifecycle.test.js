import test from 'node:test';
import assert from 'node:assert/strict';
import { Messaging } from '../src/messaging.js';

const ACCOUNT = '11111111-1111-4111-8111-111111111111';
const OTHER = '22222222-2222-4222-8222-222222222222';
const GROUP = '33333333-3333-4333-8333-333333333333';
const DEVICE = '44444444-4444-4444-8444-444444444444';
const immediateLocks = { request: async (_name, work) => work() };
function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}
class FakeVault {
  reads = [];
  writes = [];
  opens = [];
  records = new Map();
  lock() {}
  async open(account) { this.opens.push(account); }
  async create(account) { this.opens.push(account); }
  async read(key) { this.reads.push(key); return structuredClone(this.records.get(key) ?? null); }
  async write(key, value, revision) { this.writes.push({ key, value, revision }); return revision + 1; }
}
function active(api = async () => null, locks = immediateLocks) {
  const vault = new FakeVault();
  const messaging = new Messaging(api, { vault, locks });
  messaging.account = ACCOUNT;
  messaging.device = { accountId: ACCOUNT, deviceId: DEVICE, signatureKey: new Uint8Array([1, 2]) };
  return { messaging, vault };
}
function switchAccount(messaging) {
  messaging.lock();
  messaging.account = OTHER;
  messaging.device = { accountId: OTHER, deviceId: DEVICE, signatureKey: new Uint8Array([9]) };
}

test('unlock remote response cannot reopen the vault after logout/account switch', async () => {
  const delayed = deferred();
  const { messaging, vault } = active(() => delayed.promise);
  const pending = messaging.unlock(ACCOUNT, 'passphrase');
  const rejected = assert.rejects(pending, /locked/);
  switchAccount(messaging);
  delayed.resolve(null);
  await rejected;
  assert.deepEqual(vault.opens, []);
  assert.equal(messaging.account, OTHER);
});

test('queued device unlock callback cannot read under a newer account', async () => {
  const queued = deferred();
  let callback;
  const locks = { request: async (_name, work) => { callback = work; queued.resolve(); await release.promise; return callback(); } };
  const release = deferred();
  const { messaging, vault } = active(async () => null, locks);
  const pending = messaging.unlock(ACCOUNT, 'passphrase');
  const rejected = assert.rejects(pending, /locked/);
  await queued.promise;
  switchAccount(messaging);
  release.resolve();
  await rejected;
  assert.deepEqual(vault.reads, []);
  assert.equal(messaging.account, OTHER);
});

test('queued pin update cannot poison the new account device record', async () => {
  const entered = deferred(), release = deferred();
  const locks = { request: async (name, work) => {
    if (name.startsWith('private-chat-device:')) { entered.resolve(); await release.promise; }
    return work();
  } };
  const { messaging, vault } = active(undefined, locks);
  const pending = messaging.withGroup(GROUP, live => messaging.pin([
    { account_id: ACCOUNT, device_id: DEVICE, signature_key: 'AQI=' },
  ], live));
  const rejected = assert.rejects(pending, /locked/);
  await entered.promise;
  switchAccount(messaging);
  release.resolve();
  await rejected;
  assert.deepEqual(vault.reads, []);
  assert.deepEqual(vault.writes, []);
});

test('fenced save and resolve never start side effects after logout', async () => {
  const calls = [];
  const { messaging, vault } = active(async (path, body) => { calls.push({ path, body }); });
  await assert.rejects(messaging.withGroup(GROUP, async live => {
    switchAccount(messaging);
    return messaging.save(GROUP, null, { secret: 'old account' }, live);
  }), /locked/);
  assert.deepEqual(vault.writes, []);
  messaging.account = ACCOUNT;
  messaging.device = { deviceId: DEVICE };
  await assert.rejects(messaging.withGroup(GROUP, async live => {
    switchAccount(messaging);
    return messaging.resolve(GROUP, { value: { outbox: { request: {} } } }, live);
  }), /locked/);
  assert.deepEqual(calls, []);
});

test('late 404 receipt lookup cannot clear an old outbox in the new vault session', async () => {
  const entered = deferred(), release = deferred();
  const calls = [];
  const { messaging, vault } = active(async path => {
    calls.push(path);
    if (path.endsWith('/events')) throw Object.assign(new Error('Conflict'), { status: 409 });
    entered.resolve();
    await release.promise;
    throw Object.assign(new Error('Missing'), { status: 404 });
  });
  const record = { revision: 1, value: { state: new Uint8Array([1]), burns: 0, messages: [],
    outbox: { request: { operation_id: DEVICE, kind: 'application' } } } };
  const pending = messaging.withGroup(GROUP, live => messaging.resolve(GROUP, record, live));
  const rejected = assert.rejects(pending, /locked/);
  await entered.promise;
  switchAccount(messaging);
  release.resolve();
  await rejected;
  assert.equal(calls.length, 2);
  assert.deepEqual(vault.writes, []);
  assert.ok(record.value.outbox);
});

test('late snapshot must not expose group history after account switch', async () => {
  const entered = deferred(), release = deferred();
  const { messaging, vault } = active(async () => { entered.resolve(); await release.promise; return { status: 'blocked', ready: false }; });
  const pending = messaging.sync(GROUP);
  const rejected = assert.rejects(pending, /locked/);
  await entered.promise;
  switchAccount(messaging);
  release.resolve();
  await rejected;
  assert.deepEqual(vault.reads, []);
});

test('package inventory replenishes only deficit, retains old material and persists before upload', async () => {
  const calls = [];
  const { messaging, vault } = active(async (path, body) => {
    calls.push({ path, body });
    if (!body) return { packages: Array.from({ length: 7 }, (_, i) => ({ id: String(i), expires_at: Date.now() / 1000 + 1000 })) };
    assert.ok(vault.writes.length, 'new private key is durable before publication');
    assert.equal(body.packages.length, 1);
    assert.ok(!body.packages.some(p => p.id === 'consumed'));
    return null;
  });
  // Use a real device key to exercise generation without mocking MLS internals.
  const { generateDevice } = await import('../src/mls.js');
  messaging.device = await generateDevice(ACCOUNT, DEVICE);
  const packages = Array.from({ length: 7 }, (_, i) => ({ id: String(i), publication: 'published' }));
  packages.push({ id: 'consumed', publication: 'published', expires_at: 1, privatePackage: { preserved: true } });
  await messaging.withGroup(GROUP, live => messaging.publishPackages({ revision: 1, value: { packages } }, live));
  assert.equal(vault.writes.length, 2);
  assert.equal(vault.writes[0].value.packages.length, 9);
  assert.ok(vault.writes[1].value.packages.find(p => p.id === 'consumed'));
  assert.equal(calls.length, 2);
});

test('send preserves a verified non-ready result without creating ciphertext', async () => {
  const { messaging, vault } = active(async () => ({ status: 'blocked', ready: false }));
  await assert.rejects(messaging.send(GROUP, 'Keep this draft'), error => {
    assert.equal(error.code, 'NOT_READY');
    assert.equal(error.result.status, 'blocked');
    assert.deepEqual(error.result.messages, []);
    return true;
  });
  assert.deepEqual(vault.writes, []);
});

test('late prepare response cannot initialize or continue readiness after account switch', async () => {
  const entered = deferred(), release = deferred(), calls = [];
  const head = { initialized: false, ready: true, status: 'uninitialized', group_id: GROUP,
    cursor: 0, epoch: 0, roster_version: 1, desired: [] };
  const { messaging, vault } = active(async path => {
    calls.push(path);
    if (path.endsWith('/crypto')) return head;
    entered.resolve();
    await release.promise;
    return { snapshot: head, packages: [] };
  });
  const pending = messaging.ensureReady(GROUP);
  const rejected = assert.rejects(pending, /locked/);
  await entered.promise;
  switchAccount(messaging);
  release.resolve();
  await rejected;
  assert.equal(calls.length, 2);
  assert.deepEqual(vault.writes, []);
  assert.ok(vault.reads.every(key => key === GROUP));
});

test('readiness prepare conflict backoff stays fenced after logout', async () => {
  const calls = [];
  const { messaging, vault } = active(async path => {
    calls.push(path);
    if (path.endsWith('/crypto')) return { initialized: false, ready: true, status: 'uninitialized',
      group_id: GROUP, cursor: 0, epoch: 0, roster_version: 1, desired: [] };
    // Switch in the microtask after request checks liveness but before the
    // conflict backoff finishes. No retry is allowed under the new account.
    setTimeout(() => switchAccount(messaging), 0);
    throw Object.assign(new Error('Lease busy'), { status: 409 });
  });
  await assert.rejects(messaging.ensureReady(GROUP), /locked/);
  assert.equal(calls.length, 2);
  assert.deepEqual(vault.writes, []);
});
