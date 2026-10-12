// Independent MLS working-group vectors, pinned to 2034fe72e0c805a683ba76165660c834f2a8142a.
// Run with MLS_VECTOR_DIR pointing to separately downloaded JSON fixtures; no remote code executes.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import * as mls from 'ts-mls';
import { decodeRatchetTree } from 'ts-mls/ratchetTree.js';
import { createSecretTree } from 'ts-mls/secretTree.js';
import { unprotectPrivateMessage } from 'ts-mls/messageProtection.js';

const hex = text => {
  assert.match(text, /^(?:[0-9a-fA-F]{2})*$/);
  return Uint8Array.from(Buffer.from(text, 'hex'));
};
const decode = text => {
  const bytes = hex(text);
  const result = mls.decodeMlsMessage(bytes, 0);
  assert.ok(result);
  assert.equal(result[1], bytes.length);
  return result[0];
};

test('independent suite-1 application message-protection vectors', { skip: !process.env.MLS_VECTOR_DIR }, async () => {
  const fixtures = JSON.parse(await readFile(join(process.env.MLS_VECTOR_DIR, 'message-protection.json'), 'utf8'));
  const relevant = fixtures.filter(v => v.cipher_suite === 1);
  assert.ok(relevant.length > 0);
  const cs = await mls.getCiphersuiteImpl(mls.getCiphersuiteFromName('MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519'));
  for (const data of relevant) {
    const context = { version: 'mls10', cipherSuite: 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519',
      groupId: hex(data.group_id), epoch: BigInt(data.epoch), treeHash: hex(data.tree_hash),
      confirmedTranscriptHash: hex(data.confirmed_transcript_hash), extensions: [] };
    const tree = [undefined, undefined, { nodeType: 'leaf', leaf: {
      leafNodeSource: 'commit', hpkePublicKey: new Uint8Array(), signaturePublicKey: hex(data.signature_pub),
      capabilities: mls.defaultCapabilities(), parentHash: new Uint8Array(), extensions: [], signature: new Uint8Array(),
      credential: { credentialType: 'basic', identity: new Uint8Array() }
    } }];
    const secretTree = await createSecretTree(2, hex(data.encryption_secret), cs.kdf);
    const pm = decode(data.application_priv);
    assert.equal(pm.wireformat, 'mls_private_message');
    const result = await unprotectPrivateMessage(hex(data.sender_data_secret), pm.privateMessage, secretTree, tree, context, mls.defaultKeyRetentionConfig, cs);
    assert.equal(result.content.content.contentType, 'application');
    assert.equal(result.content.content.sender.leafIndex, 1);
    assert.deepEqual(result.content.content.applicationData, hex(data.application));
  }
  console.log(`message-protection: ${relevant.length} suite-1 applications verified`);
});

for (const name of ['passive-client-welcome', 'passive-client-handling-commit', 'passive-client-random']) {
  test(`independent suite-1 vectors: ${name}`, { skip: !process.env.MLS_VECTOR_DIR }, async () => {
    const fixtures = JSON.parse(await readFile(join(process.env.MLS_VECTOR_DIR, `${name}.json`), 'utf8'));
    const relevant = fixtures.filter(v => v.cipher_suite === 1);
    assert.ok(relevant.length > 0, 'No suite-1 vectors');
    const cs = await mls.getCiphersuiteImpl(mls.getCiphersuiteFromName('MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519'));
    for (const [index, data] of relevant.entries()) {
      const kp = decode(data.key_package);
      const welcome = decode(data.welcome);
      assert.equal(kp.wireformat, 'mls_key_package');
      assert.equal(welcome.wireformat, 'mls_welcome');
      const privateKeys = {
        hpkePrivateKey: hex(data.encryption_priv), initPrivateKey: hex(data.init_priv),
        signaturePrivateKey: hex(data.signature_priv)
      };
      let tree;
      if (data.ratchet_tree !== null) {
        const bytes = hex(data.ratchet_tree);
        const result = decodeRatchetTree(bytes, 0);
        assert.ok(result);
        assert.equal(result[1], bytes.length);
        tree = result[0];
      }
      const psks = Object.fromEntries(data.external_psks.map(p => [mls.bytesToBase64(hex(p.psk_id)), hex(p.psk)]));
      let state = await mls.joinGroup(welcome.welcome, kp.keyPackage, privateKeys, mls.makePskIndex(undefined, psks), cs, tree);
      assert.deepEqual(state.keySchedule.epochAuthenticator, hex(data.initial_epoch_authenticator), `initial ${index}`);
      for (const [epochIndex, epoch] of data.epochs.entries()) {
        for (const encoded of [...epoch.proposals, epoch.commit]) {
          const msg = decode(encoded);
          const psk = mls.makePskIndex(state, psks);
          const result = msg.wireformat === 'mls_private_message'
            ? await mls.processPrivateMessage(state, msg.privateMessage, psk, cs)
            : await mls.processPublicMessage(state, msg.publicMessage, psk, cs);
          state = result.newState;
        }
        assert.deepEqual(state.keySchedule.epochAuthenticator, hex(epoch.epoch_authenticator), `vector ${index}, epoch ${epochIndex}`);
      }
    }
    console.log(`${name}: ${relevant.length} suite-1 scenarios verified`);
  });
}
