import test from 'node:test';
import assert from 'node:assert/strict';
import * as adapter from '../src/mls.js';
import * as raw from 'ts-mls';

const aliceId = '00000000-0000-4000-8000-000000000001';
const bobId = '00000000-0000-4000-8000-000000000002';
const carolId = '00000000-0000-4000-8000-000000000003';
const deviceId = n => `10000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const op = n => `20000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

async function pair() {
  const a = await adapter.generateDevice(aliceId, deviceId(1));
  const b = await adapter.generateDevice(bobId, deviceId(2));
  const akp = await adapter.generatePackage(a), bkp = await adapter.generatePackage(b);
  const pins = [a, b];
  let alice = await adapter.create('test-group', akp, [a]);
  const added = await adapter.commit(alice, [{ proposalType: 'add', add: { keyPackage: await adapter.validatePackage(bkp.bytes, pins) } }], pins);
  alice = added.state;
  const bob = await adapter.join('test-group', added.welcome, bkp, pins);
  return { a, b, pins, alice, bob };
}

test('adapter authenticates sender, persists config and rejects replay/tampering', async () => {
  const { a, b, pins, alice, bob } = await pair();
  const sent = await adapter.encrypt(alice, 'Hello Bob', op(1));
  const stored = adapter.storeState(bob);
  const restored = await adapter.restoreState(stored, pins, 'test-group');
  await assert.rejects(() => adapter.decrypt(restored, sent.bytes, b.deviceId, op(1)), /submitting device/);
  await assert.rejects(() => adapter.decrypt(restored, sent.bytes, a.deviceId, op(2)), /envelope/);
  const bad = sent.bytes.slice(); bad[bad.length - 1] ^= 1;
  await assert.rejects(() => adapter.decrypt(restored, bad, a.deviceId, op(1)));
  assert.deepEqual(adapter.storeState(restored), stored, 'failed verification does not advance state');
  const received = await adapter.decrypt(restored, sent.bytes, a.deviceId, op(1));
  assert.equal(received.text, 'Hello Bob');
  assert.deepEqual(received.sender, { accountId: aliceId, deviceId: a.deviceId });
  await assert.rejects(() => adapter.decrypt(received.state, sent.bytes, a.deviceId, op(1)), 'replay');
  const reply = await adapter.encrypt(received.state, 'Hello Alice', op(3));
  assert.equal((await adapter.decrypt(sent.state, reply.bytes, b.deviceId, op(3))).text, 'Hello Alice');
  await assert.rejects(() => adapter.restoreState(stored, [a, { ...b, signatureKey: new Uint8Array(32) }], 'test-group'), /Untrusted/);
  await assert.rejects(() => adapter.restoreState(stored, pins, 'different-group'), /Wrong/);
  const trailing = new Uint8Array(sent.bytes.length + 1); trailing.set(sent.bytes);
  assert.throws(() => adapter.decodeWire(trailing, 'mls_private_message'), /encoding/);
});

test('public membership commits authenticate author and remove departed member', async () => {
  let { a, b, pins, alice, bob } = await pair();
  const c = await adapter.generateDevice(carolId, deviceId(3));
  const ckp = await adapter.generatePackage(c);
  pins = [...pins, c];
  const added = await adapter.commit(alice, [{ proposalType: 'add', add: { keyPackage: await adapter.validatePackage(ckp.bytes, pins) } }], pins);
  await assert.rejects(() => adapter.receiveCommit(bob, added.bytes, b.deviceId, pins), /submitting device/);
  bob = (await adapter.receiveCommit(bob, added.bytes, a.deviceId, pins)).state;
  alice = added.state;
  assert.equal(alice.historicalReceiverData.size, 0, 'no retained obsolete epochs');
  assert.equal((await adapter.restoreState(adapter.storeState(bob), pins, 'test-group')).historicalReceiverData.size, 0);
  let carol = await adapter.join('test-group', added.welcome, ckp, pins);
  const bLeaf = adapter.roster(alice).find(p => p.deviceId === b.deviceId).leafIndex;
  const remaining = [a, c];
  const removed = await adapter.commit(alice, [{ proposalType: 'remove', remove: { removed: bLeaf } }], remaining);
  carol = (await adapter.receiveCommit(carol, removed.bytes, a.deviceId, remaining)).state;
  const after = await adapter.encrypt(removed.state, 'Only remaining members', op(4));
  assert.equal((await adapter.decrypt(carol, after.bytes, a.deviceId, op(4))).text, 'Only remaining members');
  await assert.rejects(() => adapter.decrypt(bob, after.bytes, a.deviceId, op(4)), /epoch/);
});

test('definitively rejected application burns generation; public commit rejection preserves parent', async () => {
  const { a, pins, alice, bob } = await pair();
  const rejected = await adapter.encrypt(alice, 'Rejected by cursor conflict', op(10));
  const accepted = await adapter.encrypt(rejected.state, 'Fresh generation', op(11));
  const received = await adapter.decrypt(bob, accepted.bytes, a.deviceId, op(11));
  assert.equal(received.text, 'Fresh generation');
  await assert.rejects(() => adapter.decrypt(received.state, rejected.bytes, a.deviceId, op(10)));
  const before = adapter.storeState(accepted.state);
  await adapter.commit(accepted.state, [], pins);
  assert.deepEqual(adapter.storeState(accepted.state), before, 'public candidate does not consume parent state');
});

test('offline Welcome can use package valid at admission, not an expired fresh offer', async () => {
  const a = await adapter.generateDevice(aliceId, deviceId(1));
  const b = await adapter.generateDevice(bobId, deviceId(2));
  const cs = await raw.getCiphersuiteImpl(raw.getCiphersuiteFromName(adapter.SUITE));
  const now = BigInt(Math.floor(Date.now() / 1000));
  const generated = await raw.generateKeyPackageWithKey(adapter.credential(bobId, b.deviceId), raw.defaultCapabilities(),
    { notBefore: now - 1000n, notAfter: now - 500n }, [], { publicKey: b.signatureKey, signKey: b.signKey }, cs);
  const bkp = { bytes: raw.encodeMlsMessage({ version: 'mls10', wireformat: 'mls_key_package', keyPackage: generated.publicPackage }), privatePackage: generated.privatePackage };
  await assert.rejects(() => adapter.validatePackage(bkp.bytes, [a, b]), /Expired/);
  assert.equal((await adapter.validatePackage(bkp.bytes, [a, b], Number(now - 750n))).cipherSuite, adapter.SUITE);
  await assert.rejects(() => adapter.validatePackage(bkp.bytes, [a, b], Number(now + 1000n)), /admission time/);
});

test('device identity accepts only canonical account/device binding', async () => {
  assert.deepEqual(adapter.identity(adapter.credential(aliceId, deviceId(1))), { accountId: aliceId, deviceId: deviceId(1) });
  assert.throws(() => adapter.credential('alice', deviceId(1)));
  assert.throws(() => adapter.identity({ credentialType: 'basic', identity: new TextEncoder().encode('alice') }));
});
