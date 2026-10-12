// Compatibility gate: proves ts-mls 1.6.4 (positional API) handles our flows before the app relies on it:
// create, add via serialized key package, welcome with ratchet tree, messages both ways, state
// serialization round-trip, tamper rejection, third member, removal.
import * as mls from 'ts-mls';

const enc = s => new TextEncoder().encode(s);
const dec = b => new TextDecoder().decode(b);
const roundTrip = msg => mls.decodeMlsMessage(mls.encodeMlsMessage(msg), 0)[0];

export async function runMlsFlow(assert) {
  const cs = await mls.getCiphersuiteImpl(mls.getCiphersuiteFromName('MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519'));
  const keyPackage = name => mls.generateKeyPackage({ credentialType: 'basic', identity: enc(name) }, mls.defaultCapabilities(), mls.defaultLifetime, [], cs);
  const alice = await keyPackage('alice'), bob = await keyPackage('bob'), carol = await keyPackage('carol');

  let a = await mls.createGroup(enc('g1'), alice.publicPackage, alice.privatePackage, [], cs);
  const bobKp = roundTrip({ version: 'mls10', wireformat: 'mls_key_package', keyPackage: bob.publicPackage });
  const add = await mls.createCommit({ state: a, cipherSuite: cs }, { extraProposals: [{ proposalType: 'add', add: { keyPackage: bobKp.keyPackage } }], ratchetTreeExtension: true });
  a = add.newState;
  const welcome = roundTrip({ version: 'mls10', wireformat: 'mls_welcome', welcome: add.welcome });
  let b = await mls.joinGroup(welcome.welcome, bob.publicPackage, bob.privatePackage, mls.emptyPskIndex, cs);

  const send = async (state, text) => {
    const r = await mls.createApplicationMessage(state, enc(text), cs);
    return [r.newState, mls.encodeMlsMessage({ version: 'mls10', wireformat: 'mls_private_message', privateMessage: r.privateMessage })];
  };
  const recv = (state, bytes) => mls.processMessage(mls.decodeMlsMessage(bytes, 0)[0], state, mls.emptyPskIndex, mls.acceptAll, cs);

  let bytes, r;
  [a, bytes] = await send(a, 'hi bob');
  r = await recv(b, bytes); b = r.newState; assert.equal(r.kind, 'applicationMessage'); assert.equal(dec(r.message), 'hi bob');
  [b, bytes] = await send(b, 'hi alice');
  r = await recv(a, bytes); a = r.newState; assert.equal(dec(r.message), 'hi alice');

  // Persist and restore (group state + config, as the app will store it).
  const stored = mls.encodeGroupState(b);
  const [restored] = mls.decodeGroupState(stored, 0);
  b = { ...restored, clientConfig: b.clientConfig };

  [a, bytes] = await send(a, 'secret');
  const bad = bytes.slice(); bad[bad.length - 5] ^= 1;
  await assert.rejects(() => recv(b, bad), 'tampered ciphertext rejected');
  r = await recv(b, bytes); b = r.newState; assert.equal(dec(r.message), 'secret');

  const add2 = await mls.createCommit({ state: a, cipherSuite: cs }, { extraProposals: [{ proposalType: 'add', add: { keyPackage: carol.publicPackage } }], ratchetTreeExtension: true });
  a = add2.newState;
  r = await recv(b, mls.encodeMlsMessage(add2.commit)); b = r.newState; assert.equal(r.kind, 'newState');
  let c = await mls.joinGroup(add2.welcome, carol.publicPackage, carol.privatePackage, mls.emptyPskIndex, cs);
  [c, bytes] = await send(c, 'hello all');
  r = await recv(a, bytes); a = r.newState; assert.equal(dec(r.message), 'hello all');
  r = await recv(b, bytes); b = r.newState; assert.equal(dec(r.message), 'hello all');

  const rm = await mls.createCommit({ state: a, cipherSuite: cs }, { extraProposals: [{ proposalType: 'remove', remove: { removed: 1 } }] });
  a = rm.newState;
  const rmBytes = mls.encodeMlsMessage(rm.commit);
  c = (await recv(c, rmBytes)).newState;
  const bAfter = (await recv(b, rmBytes)).newState;
  assert.equal(bAfter.groupActiveState.kind, 'removedFromGroup');
  [a, bytes] = await send(a, 'after removal');
  assert.equal(dec((await recv(c, bytes)).message), 'after removal');
  await assert.rejects(() => recv(bAfter, bytes), 'removed member cannot decrypt');
  // getGroupMembers is declared but not exported in 1.6.4; leaves are read from the ratchet tree instead.
  const members = a.ratchetTree.filter(n => n?.nodeType === 'leaf').map(n => dec(n.leaf.credential.identity));
  assert.deepEqual(members.sort(), ['alice', 'carol']);
}
