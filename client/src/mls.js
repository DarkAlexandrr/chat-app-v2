// Version-pinned application boundary for ts-mls 1.6.4. All protocol crypto stays in the library.
import * as mls from 'ts-mls';
import { defaultClientConfig } from 'ts-mls/clientConfig.js';
import { unprotectPrivateMessage } from 'ts-mls/messageProtection.js';
import { verifyKeyPackage, makeKeyPackageRef } from 'ts-mls/keyPackage.js';
import { verifyLeafNodeSignatureKeyPackage } from 'ts-mls/leafNode.js';

export const SUITE = 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519';
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MAX_WIRE = 128 * 1024;
const MAX_STATE = 4 * 1024 * 1024;
let suitePromise;
const suite = () => suitePromise ??= mls.getCiphersuiteImpl(mls.getCiphersuiteFromName(SUITE));
const require = (value, message) => { if (!value) throw new Error(message); };
const equal = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && a.length === b.length && a.every((v, i) => v === b[i]);

export function credential(accountId, deviceId) {
  require(UUID.test(accountId) && UUID.test(deviceId), 'Invalid messaging identity');
  return { credentialType: 'basic', identity: encoder.encode(`private-chat:v1:${accountId}:${deviceId}`) };
}

export function identity(value) {
  require(value?.credentialType === 'basic' && value.identity instanceof Uint8Array && value.identity.length === 89, 'Unsupported credential');
  const text = decoder.decode(value.identity);
  const parts = text.split(':');
  require(parts.length === 4 && parts[0] === 'private-chat' && parts[1] === 'v1' && UUID.test(parts[2]) && UUID.test(parts[3]), 'Invalid messaging identity');
  return { accountId: parts[2], deviceId: parts[3] };
}

// Pins are immutable snapshots supplied from the encrypted vault, not a mutable lookup during verification.
export function securityConfig(pins) {
  require(Array.isArray(pins) && pins.length > 0 && pins.length <= 32, 'Invalid pinned roster');
  const trusted = new Map();
  for (const pin of pins) {
    credential(pin.accountId, pin.deviceId);
    require(pin.signatureKey instanceof Uint8Array && pin.signatureKey.length === 32 && !trusted.has(pin.deviceId), 'Invalid device pin');
    trusted.set(pin.deviceId, { accountId: pin.accountId, signatureKey: pin.signatureKey.slice() });
  }
  return {
    ...defaultClientConfig,
    // Events are processed in server order. No old-epoch message delivery is permitted by this adapter.
    keyRetentionConfig: { retainKeysForGenerations: 0, retainKeysForEpochs: 0, maximumForwardRatchetSteps: 64 },
    authService: {
      async validateCredential(value, key) {
        try {
          const who = identity(value), pin = trusted.get(who.deviceId);
          return pin?.accountId === who.accountId && equal(pin.signatureKey, key);
        } catch { return false; }
      }
    }
  };
}

export function decodeWire(bytes, expected) {
  require(bytes instanceof Uint8Array && bytes.length > 0 && bytes.length <= MAX_WIRE, 'Invalid MLS message size');
  const result = mls.decodeMlsMessage(bytes, 0);
  require(result && result[1] === bytes.length && result[0].version === 'mls10', 'Invalid MLS encoding');
  require(result[0].wireformat === expected, 'Unsupported MLS wire format');
  return result[0];
}

export function storeState(state) {
  // 1.6.4 uses slice(-max) for retention; max=0 would retain every old epoch.
  // Our strictly ordered profile never accepts old epochs, so never persist those secrets.
  const bytes = mls.encodeGroupState({ ...state, historicalReceiverData: new Map() });
  require(bytes.length <= MAX_STATE, 'MLS state exceeds limit');
  return bytes;
}

export async function restoreState(bytes, pins, groupId) {
  require(bytes instanceof Uint8Array && bytes.length > 0 && bytes.length <= MAX_STATE, 'Invalid MLS state size');
  const result = mls.decodeGroupState(bytes, 0);
  require(result && result[1] === bytes.length, 'Invalid MLS state encoding');
  const state = { ...result[0], historicalReceiverData: new Map(), clientConfig: securityConfig(pins) };
  require(equal(state.groupContext.groupId, encoder.encode(groupId)), 'Wrong MLS group');
  await checkRoster(state, pins);
  return state;
}

export async function checkRoster(state, pins) {
  require(state.groupContext.cipherSuite === SUITE && state.groupContext.version === 'mls10', 'Unsupported MLS group');
  require(state.groupContext.extensions.length === 0 && Object.keys(state.unappliedProposals).length === 0, 'Unsupported MLS group extensions or proposals');
  const seen = new Set();
  const members = [];
  for (const node of state.ratchetTree) {
    if (node?.nodeType !== 'leaf') continue;
    const leaf = node.leaf;
    const who = identity(leaf.credential);
    require(!seen.has(who.accountId), 'Duplicate account in MLS roster');
    seen.add(who.accountId);
    require(await state.clientConfig.authService.validateCredential(leaf.credential, leaf.signaturePublicKey), 'Untrusted MLS identity');
    require(pins.some(p => p.accountId === who.accountId && p.deviceId === who.deviceId && equal(p.signatureKey, leaf.signaturePublicKey)), 'Unexpected MLS member');
    members.push(who);
  }
  require(members.length === pins.length && members.length <= 32, 'MLS roster mismatch');
  return members;
}

export async function generateDevice(accountId, deviceId) {
  credential(accountId, deviceId);
  const cs = await suite();
  const key = await cs.signature.keygen();
  return { accountId, deviceId, signatureKey: key.publicKey, signKey: key.signKey };
}

export async function generatePackage(device) {
  const cs = await suite();
  const now = BigInt(Math.floor(Date.now() / 1000));
  const result = await mls.generateKeyPackageWithKey(
    credential(device.accountId, device.deviceId), mls.defaultCapabilities(),
    { notBefore: now - 60n, notAfter: now + 7n * 86400n }, [],
    { publicKey: device.signatureKey, signKey: device.signKey }, cs
  );
  return {
    bytes: mls.encodeMlsMessage({ version: 'mls10', wireformat: 'mls_key_package', keyPackage: result.publicPackage }),
    privatePackage: result.privatePackage,
    reference: await makeKeyPackageRef(result.publicPackage, cs.hash)
  };
}

export async function validatePackage(bytes, pins, acceptedAt = null) {
  const kp = decodeWire(bytes, 'mls_key_package').keyPackage;
  const config = securityConfig(pins), cs = await suite();
  require(kp.cipherSuite === SUITE && kp.version === 'mls10' && kp.extensions.length === 0 && kp.leafNode.extensions.length === 0, 'Unsupported key package');
  require(await config.authService.validateCredential(kp.leafNode.credential, kp.leafNode.signaturePublicKey), 'Untrusted key package');
  require(await verifyKeyPackage(kp, cs.signature) && await verifyLeafNodeSignatureKeyPackage(kp.leafNode, cs.signature), 'Invalid key package signature');
  const now = Math.floor(Date.now() / 1000);
  require(acceptedAt === null || (Number.isSafeInteger(acceptedAt) && acceptedAt > 0 && acceptedAt <= now + 60), 'Invalid package admission time');
  // Fresh offers must be valid now. A durable offline Welcome uses its original admission time.
  const at = BigInt(acceptedAt ?? now);
  const lifetime = kp.leafNode.lifetime;
  require(lifetime && lifetime.notBefore <= at && lifetime.notAfter > at && lifetime.notAfter - lifetime.notBefore <= 8n * 86400n, 'Expired or invalid key package');
  return kp;
}

export async function create(groupId, ownPackage, pins) {
  require(typeof groupId === 'string' && groupId.length > 0 && groupId.length <= 128, 'Invalid group ID');
  const kp = await validatePackage(ownPackage.bytes, pins);
  const state = await mls.createGroup(encoder.encode(groupId), kp, ownPackage.privatePackage, [], await suite(), securityConfig(pins));
  await checkRoster(state, pins);
  return state;
}

export async function join(groupId, welcomeBytes, ownPackage, pins, acceptedAt = null) {
  const kp = await validatePackage(ownPackage.bytes, pins, acceptedAt);
  const welcome = decodeWire(welcomeBytes, 'mls_welcome').welcome;
  require(welcome.cipherSuite === SUITE, 'Unsupported Welcome suite');
  const state = await mls.joinGroup(welcome, kp, ownPackage.privatePackage, mls.emptyPskIndex, await suite(), undefined, undefined, securityConfig(pins));
  require(equal(state.groupContext.groupId, encoder.encode(groupId)), 'Wrong Welcome group');
  await checkRoster(state, pins);
  return state;
}

function routing(state, content) {
  require(state.groupActiveState.kind === 'active', 'MLS group is not active');
  require(equal(content.groupId, state.groupContext.groupId) && content.epoch === state.groupContext.epoch, 'Wrong MLS group or epoch');
}

async function sender(state, index, expectedDevice) {
  require(Number.isSafeInteger(index) && index >= 0 && index < 32, 'Invalid MLS sender index');
  const node = state.ratchetTree[index * 2];
  require(node?.nodeType === 'leaf', 'MLS sender is a blank leaf');
  const who = identity(node.leaf.credential);
  require(await state.clientConfig.authService.validateCredential(node.leaf.credential, node.leaf.signaturePublicKey), 'Untrusted MLS sender');
  require(!expectedDevice || who.deviceId === expectedDevice, 'MLS sender does not match submitting device');
  return who;
}

export async function encrypt(state, text, operationId) {
  require(typeof text === 'string' && text.trim().length > 0 && encoder.encode(text).length <= 8192 && UUID.test(operationId), 'Invalid message');
  require(state.groupActiveState.kind === 'active', 'MLS group is not active');
  const payload = encoder.encode(JSON.stringify({ v: 1, id: operationId, text }));
  const result = await mls.createApplicationMessage(state, payload, await suite());
  const bytes = mls.encodeMlsMessage({ version: 'mls10', wireformat: 'mls_private_message', privateMessage: result.privateMessage });
  require(bytes.length <= 32768, 'Encrypted message exceeds limit');
  return { state: result.newState, bytes, consumed: result.consumed };
}

export async function decrypt(state, bytes, expectedDevice, operationId) {
  require(bytes.length <= 32768, 'Encrypted message exceeds limit');
  const pm = decodeWire(bytes, 'mls_private_message').privateMessage;
  routing(state, pm);
  require(pm.contentType === 'application' && pm.authenticatedData.length === 0, 'Unsupported private message');
  const result = await unprotectPrivateMessage(
    state.keySchedule.senderDataSecret, pm, state.secretTree, state.ratchetTree,
    state.groupContext, state.clientConfig.keyRetentionConfig, await suite()
  );
  const content = result.content.content;
  require(content.contentType === 'application' && content.sender.senderType === 'member', 'Invalid application content');
  const who = await sender(state, content.sender.leafIndex, expectedDevice);
  const payload = JSON.parse(decoder.decode(content.applicationData));
  require(payload && Object.keys(payload).sort().join(',') === 'id,text,v' && payload.v === 1 && payload.id === operationId && UUID.test(payload.id), 'Invalid message envelope');
  require(typeof payload.text === 'string' && payload.text.trim().length > 0 && encoder.encode(payload.text).length <= 8192, 'Invalid message text');
  return { state: { ...state, secretTree: result.tree }, text: payload.text, sender: who, consumed: result.consumed };
}

function supportedCommit(msg) {
  require(msg.senderType === 'member' && msg.content.sender.senderType === 'member' && msg.content.contentType === 'commit' && msg.content.authenticatedData.length === 0, 'Unsupported commit');
  require(msg.content.commit.proposals.every(p => p.proposalOrRefType === 'proposal' && ['add', 'remove', 'update'].includes(p.proposal.proposalType)), 'Unsupported commit proposal');
}

export async function commit(state, proposals, pins) {
  require(proposals.every(p => ['add', 'remove', 'update'].includes(p.proposalType)), 'Unsupported commit proposal');
  const configured = { ...state, clientConfig: securityConfig(pins) };
  const result = await mls.createCommit({ state: configured, cipherSuite: await suite(), pskIndex: mls.emptyPskIndex }, {
    wireAsPublicMessage: true, extraProposals: proposals, ratchetTreeExtension: true
  });
  supportedCommit(result.commit.publicMessage);
  await checkRoster(result.newState, pins);
  return {
    state: { ...result.newState, historicalReceiverData: new Map() }, bytes: mls.encodeMlsMessage(result.commit), consumed: result.consumed,
    welcome: result.welcome ? mls.encodeMlsMessage({ version: 'mls10', wireformat: 'mls_welcome', welcome: result.welcome }) : null
  };
}

export async function receiveCommit(state, bytes, expectedDevice, pins) {
  const pm = decodeWire(bytes, 'mls_public_message').publicMessage;
  routing(state, pm.content);
  supportedCommit(pm);
  // This is only an early consistency check. processPublicMessage verifies signature and membership tag.
  const who = await sender(state, pm.content.sender.leafIndex, expectedDevice);
  const configured = { ...state, clientConfig: securityConfig(pins) };
  const result = await mls.processPublicMessage(configured, pm, mls.emptyPskIndex, await suite(), () => 'accept');
  require(result.actionTaken === 'accept' && result.newState.groupContext.epoch === state.groupContext.epoch + 1n, 'Commit did not advance epoch');
  await checkRoster(result.newState, pins);
  return { state: { ...result.newState, historicalReceiverData: new Map() }, sender: who, consumed: result.consumed };
}

export function roster(state) {
  return state.ratchetTree.flatMap((node, index) => node?.nodeType === 'leaf'
    ? [{ ...identity(node.leaf.credential), signatureKey: node.leaf.signaturePublicKey.slice(), leafIndex: index / 2 }] : []);
}
