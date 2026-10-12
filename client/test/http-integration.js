// Opt-in, destructive integration check for the disposable Rust/PostgreSQL service only.
// Real HTTPS, account cookie jars, production Messaging + Vault + MLS adapter. No transport double.
// Local storage holds encrypted Vault envelopes; recreating a client retains those envelopes only.
import assert from 'node:assert/strict';
import https from 'node:https';
import { webcrypto } from 'node:crypto';
import { access } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { Messaging } from '../src/messaging.js';
import { Vault, VaultError } from '../src/vault.js';
import * as mls from '../src/mls.js';
import { fromBase64 } from '../src/messaging.js';

const ORIGIN = 'https://backend-https:8443';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
if (!globalThis.crypto) globalThis.crypto = webcrypto;
let stage = 'environment guards';

async function guard() {
  if (process.env.TEST_MESSAGING_ORIGIN !== ORIGIN || process.env.TEST_MESSAGING_DISPOSABLE !== '1') {
    throw new Error('Require exact disposable test origin and explicit opt-in');
  }
  if (!process.env.NODE_EXTRA_CA_CERTS || process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
    throw new Error('Require trusted test CA; TLS verification must stay enabled');
  }
  await access(process.env.NODE_EXTRA_CA_CERTS);
}

class MemoryStorage {
  headers = new Map();
  records = new Map();
  failNextWrite = false;
  async getHeader(account) { return structuredClone(this.headers.get(account) ?? null); }
  async getRecord(account, key) { return structuredClone(this.records.get(`${account}:${key}`) ?? null); }
  async createHeader(account, header, signal) {
    signal.throwIfAborted();
    if (this.headers.has(account)) throw new VaultError('EXISTS', 'Vault already exists');
    const detached = structuredClone(header);
    signal.throwIfAborted();
    this.headers.set(account, detached);
  }
  async compareAndSwap(account, key, record, expected, signal) {
    signal.throwIfAborted();
    const id = `${account}:${key}`;
    if ((this.records.get(id)?.revision ?? 0) !== expected) throw new VaultError('CONFLICT', 'Stale revision');
    if (this.failNextWrite) {
      this.failNextWrite = false;
      throw new VaultError('TEST_DISK_FAILURE', 'Injected local acknowledgement persistence failure');
    }
    const detached = structuredClone(record);
    signal.throwIfAborted();
    // No await between comparison and commit: atomic within this Node process.
    this.records.set(id, detached);
  }
}

// Real keyed mutual exclusion, including different coordinator instances on reload.
const tails = new Map();
const locks = {
  async request(name, work) {
    const previous = tails.get(name) ?? Promise.resolve();
    let release;
    const held = new Promise(resolve => { release = resolve; });
    const tail = previous.then(() => held);
    tails.set(name, tail);
    await previous;
    try { return await work(); }
    finally { release(); if (tails.get(name) === tail) tails.delete(name); }
  }
};

class AccountHttp {
  cookies = new Map();
  onResponse = null;
  api = (path, body) => this.request(path, body);
  async request(path, body) {
    // Only relative /api routes are allowed. Never redirect cookies or requests elsewhere.
    if (typeof path !== 'string' || !/^[a-z][a-z0-9/?=&_-]*$/.test(path) || path.includes('..')) {
      throw new Error('Invalid test API path');
    }
    const url = new URL(`/api/${path}`, ORIGIN);
    if (url.origin !== ORIGIN) throw new Error('Invalid test origin');
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const headers = { Accept: 'application/json', Origin: ORIGIN };
    if (this.cookies.size) headers.Cookie = [...this.cookies].map(([key, value]) => `${key}=${value}`).join('; ');
    if (payload !== undefined) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }
    const result = await new Promise((resolve, reject) => {
      const request = https.request(url, { method: payload === undefined ? 'GET' : 'POST', headers,
        rejectUnauthorized: true }, response => {
        const chunks = [];
        let size = 0;
        response.on('data', chunk => {
          size += chunk.length;
          if (size > 6 * 1024 * 1024) response.destroy(new Error('Test response exceeds limit'));
          else chunks.push(chunk);
        });
        response.on('error', reject);
        response.on('end', () => resolve({ status: response.statusCode, headers: response.headers,
          text: Buffer.concat(chunks).toString('utf8') }));
      });
      request.setTimeout(5000, () => request.destroy(new Error('Test HTTPS timeout')));
      request.on('error', reject);
      request.end(payload);
    });
    for (const cookie of result.headers['set-cookie'] ?? []) {
      // The backend's sole authentication cookie is host-only, Secure and Path=/.
      const [pair, ...attributes] = cookie.split(';').map(value => value.trim());
      const separator = pair.indexOf('=');
      const name = pair.slice(0, separator), value = pair.slice(separator + 1);
      if (separator < 1 || name !== '__Host-session' || !attributes.includes('Secure') ||
          !attributes.includes('HttpOnly') || !attributes.includes('Path=/') ||
          attributes.some(attribute => /^domain=/i.test(attribute))) throw new Error('Unexpected session cookie contract');
      if (!value || attributes.includes('Max-Age=0')) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    if (result.status < 200 || result.status >= 300) {
      // Do not retain response bodies, cookies, credentials or ciphertext in errors.
      throw Object.assign(new Error('Test API returned non-success status'), { status: result.status });
    }
    const parsed = result.text.trim() ? JSON.parse(result.text) : null;
    // Observation only, AFTER a genuine server success. No fabricated transport response.
    this.onResponse?.(path, body, parsed);
    return parsed;
  }
}

function coordinator(account) {
  return new Messaging(account.http.api, { vault: new Vault({ crypto: webcrypto, storage: account.storage }), locks });
}

async function register(label) {
  const account = { username: `it_${label}_${crypto.randomUUID().replaceAll('-', '').slice(0, 16)}`,
    password: crypto.randomUUID() + crypto.randomUUID(), passphrase: crypto.randomUUID() + crypto.randomUUID(),
    http: new AccountHttp(), storage: new MemoryStorage() };
  assert.equal(await account.http.api('register', { username: account.username, password: account.password }), null);
  assert.equal(account.http.cookies.size, 1);
  const user = await account.http.api('me');
  assert.equal(user.username, account.username);
  assert.match(user.id, UUID);
  account.id = user.id;
  account.client = coordinator(account);
  await account.client.unlock(account.id, account.passphrase, true);
  const device = await account.http.api('crypto/device');
  assert.equal(device.device_id, account.client.device.deviceId);
  assert.equal(device.signature_key, Buffer.from(account.client.device.signatureKey).toString('base64'));
  const inventory = await account.http.api('crypto/packages');
  assert.equal(inventory.packages.length, 8);
  // Real immutable device/package upload retries, before any package is burned.
  assert.deepEqual(await account.http.api('crypto/device', { device_id: device.device_id,
    signature_key: device.signature_key }), device);
  const local = await account.client.vault.read(account.id);
  const bundle = { device_id: device.device_id, packages: local.value.packages.map(p => ({
    id: p.id, bytes: Buffer.from(p.bytes).toString('base64'), reference: Buffer.from(p.reference).toString('base64'),
    expires_at: p.expires_at })) };
  assert.equal(await account.http.api('crypto/packages', bundle), null);
  assert.deepEqual(await account.http.api('crypto/packages'), inventory);
  return account;
}

async function befriend(from, to) {
  await from.http.api('friends/requests', { username: to.username });
  assert.ok((await to.http.api('friends')).incoming.some(p => p.id === from.id));
  assert.equal(await to.http.api(`friends/${from.id}/accept`, {}), null);
  const friend = (await from.http.api('friends')).friends.find(p => p.id === to.id);
  assert.match(friend?.conversation_id, UUID);
  assert.equal((await to.http.api('friends')).friends.find(p => p.id === from.id)?.conversation_id, friend.conversation_id);
  return friend.conversation_id;
}

async function reload(account) {
  account.client.lock();
  account.client = coordinator(account);
  await account.client.unlock(account.id, account.passphrase);
}

async function ready(account, id) {
  const result = await account.client.sync(id);
  assert.equal(result.status, 'ready');
  return result;
}

async function expectHttpStatus(work, status) {
  await assert.rejects(work, error => error.status === status);
}

async function run() {
  await guard();
  stage = 'bounded backend HTTPS readiness';
  const probe = new AccountHttp();
  let healthy = false, readinessError;
  for (let attempt = 0; attempt < 60; attempt++) {
    try { assert.equal(await probe.api('health'), null); healthy = true; break; }
    catch (error) { readinessError = error; if (attempt < 59) await delay(1000); }
  }
  if (!healthy) throw readinessError;

  stage = 'two-account registration, cookies, enrollment and immutable package retries';
  const alice = await register('alice'), bob = await register('bob');
  assert.notEqual(alice.id, bob.id);
  assert.notEqual(alice.http.cookies.get('__Host-session'), bob.http.cookies.get('__Host-session'));
  const capabilities = await alice.http.api('capabilities');
  assert.equal(capabilities.messaging, false, 'This runner must not enable the production UI capability');

  stage = 'accepted friend DM, real MLS initialization and offline Welcome';
  const dm = await befriend(alice, bob);
  assert.equal((await alice.client.sync(dm)).status, 'initializing');
  bob.client.lock();
  assert.equal((await alice.client.initialize(dm)).status, 'ready');
  await alice.client.send(dm, 'offline encrypted hello');
  await reload(bob);
  assert.equal((await ready(bob, dm)).messages[0].text, 'offline encrypted hello');
  await bob.client.send(dm, 'encrypted reply');
  assert.equal((await ready(alice, dm)).messages.at(-1).text, 'encrypted reply');
  assert.equal((await alice.client.fingerprints(dm)).length, 2);

  stage = 'accepted event, local acknowledgement failure, encrypted-vault reload and exact HTTP retry';
  const accepted = [], before = await alice.http.api(`conversations/${dm}/crypto`);
  alice.http.onResponse = (path, body, receipt) => {
    if (path === `conversations/${dm}/crypto/events` && body?.kind === 'application') {
      accepted.push({ request: structuredClone(body), receipt: structuredClone(receipt) });
      if (accepted.length === 1) alice.storage.failNextWrite = true;
    }
  };
  await assert.rejects(() => alice.client.send(dm, 'durable exact retry'), error => error.code === 'TEST_DISK_FAILURE');
  assert.equal(accepted.length, 1);
  const pending = await alice.client.vault.read(dm);
  assert.deepEqual(pending.value.outbox.request, accepted[0].request);
  assert.equal(pending.value.messages.at(-1).status, 'pending');
  await reload(alice);
  const recovered = await ready(alice, dm);
  assert.equal(accepted.length, 2);
  assert.deepEqual(accepted[1], accepted[0], 'Retry must preserve the complete request and receipt');
  alice.http.onResponse = null;
  assert.equal(recovered.messages.at(-1).status, 'sent');
  assert.equal(recovered.messages.at(-1).text, 'durable exact retry');
  const after = await alice.http.api(`conversations/${dm}/crypto`);
  assert.equal(after.cursor, before.cursor + 1);
  const page = await bob.http.api(`conversations/${dm}/crypto/events?after=${before.cursor}`);
  assert.equal(page.events.length, 1);
  assert.equal(page.events[0].operation_id, accepted[0].request.operation_id);
  assert.deepEqual(await alice.http.api(`conversations/${dm}/crypto/operations/${accepted[0].request.operation_id}`), accepted[0].receipt);
  await expectHttpStatus(() => bob.http.api(`conversations/${dm}/crypto/operations/${accepted[0].request.operation_id}`), 404);
  assert.equal((await ready(bob, dm)).messages.filter(m => m.text === 'durable exact retry').length, 1);
  await reload(bob);
  assert.equal((await ready(bob, dm)).messages.at(-1).text, 'durable exact retry');

  stage = 'three-account group initialization and bidirectional MLS text';
  const carol = await register('carol');
  await befriend(alice, carol);
  const group = await alice.http.api('conversations', { title: 'Disposable MLS integration group', usernames: [bob.username, carol.username] });
  assert.match(group.id, UUID);
  assert.equal(group.member_count, 3);
  assert.equal((await alice.client.initialize(group.id)).status, 'ready');
  await ready(bob, group.id); await ready(carol, group.id);
  await carol.client.send(group.id, 'three-member encrypted hello');
  assert.equal((await ready(alice, group.id)).messages.at(-1).text, 'three-member encrypted hello');
  assert.equal((await ready(bob, group.id)).messages.at(-1).text, 'three-member encrypted hello');
  await alice.client.send(group.id, 'group encrypted reply');
  assert.equal((await ready(carol, group.id)).messages.at(-1).text, 'group encrypted reply');

  stage = 'leave authorization, real removal commit and removed-member crypto rejection';
  const removedRecord = await carol.client.vault.read(group.id);
  const oldState = await mls.restoreState(removedRecord.value.state, removedRecord.value.pins, group.id);
  assert.equal(await carol.http.api(`conversations/${group.id}/leave`, {}), null);
  await expectHttpStatus(() => carol.http.api(`conversations/${group.id}/crypto`), 404);
  await expectHttpStatus(() => carol.http.api(`conversations/${group.id}/crypto/events?after=0`), 404);
  assert.equal((await alice.client.sync(group.id)).status, 'membership');
  assert.equal((await alice.client.reconcile(group.id)).status, 'ready');
  await ready(bob, group.id);
  assert.equal((await alice.http.api(`conversations/${group.id}/crypto`)).roster.length, 2);
  await alice.client.send(group.id, 'only remaining members');
  assert.equal((await ready(bob, group.id)).messages.at(-1).text, 'only remaining members');
  const removalPage = await alice.http.api(`conversations/${group.id}/crypto/events?after=${removedRecord.value.cursor}`);
  assert.deepEqual(removalPage.events.map(e => e.kind), ['commit', 'application']);
  const postRemoval = removalPage.events[1];
  await assert.rejects(() => mls.decrypt(oldState, fromBase64(postRemoval.bytes), postRemoval.device_id, postRemoval.operation_id));
  await reload(bob);
  assert.equal((await ready(bob, group.id)).messages.at(-1).text, 'only remaining members');

  stage = 'pair blocking freezes DM/group and real HTTP write authorization';
  const lastDmEvent = (await alice.http.api(`conversations/${dm}/crypto/events?after=0`)).events.at(-1);
  assert.equal(await bob.http.api(`friends/${alice.id}/block`, {}), null);
  for (const id of [dm, group.id]) {
    for (const account of [alice, bob]) {
      const head = await account.http.api(`conversations/${id}/crypto`);
      assert.equal(head.status, 'blocked'); assert.equal(head.ready, false);
      assert.equal((await account.client.sync(id)).status, 'blocked');
      await assert.rejects(() => account.client.send(id, 'must never be sent'));
      await expectHttpStatus(() => account.http.api(`conversations/${id}/crypto/prepare`, {
        device_id: account.client.device.deviceId, operation_id: crypto.randomUUID() }), 403);
    }
  }
  // Reuse valid encrypted bytes with a fresh operation id: policy must reject before acceptance.
  const blockedHead = await alice.http.api(`conversations/${dm}/crypto`);
  await expectHttpStatus(() => alice.http.api(`conversations/${dm}/crypto/events`, {
    ...accepted[0].request, operation_id: crypto.randomUUID(), expected_cursor: blockedHead.cursor,
    expected_epoch: blockedHead.epoch, roster_version: blockedHead.roster_version }), 403);
  assert.equal((await alice.http.api(`conversations/${dm}/crypto`)).cursor, lastDmEvent.cursor);
  assert.equal(await bob.http.api(`friends/${alice.id}/unblock`, {}), null);
  // Policy version changes require a verified MLS reconciliation even when the roster is unchanged.
  for (const id of [dm, group.id]) {
    const result = await alice.client.sync(id);
    if (result.status === 'membership') assert.equal((await alice.client.reconcile(id)).status, 'ready');
    else assert.equal(result.status, 'ready');
    await ready(bob, id);
  }
  await bob.client.send(dm, 'encrypted after unblock');
  assert.equal((await ready(alice, dm)).messages.at(-1).text, 'encrypted after unblock');

  stage = 'logout invalidates real session cookies';
  for (const account of [alice, bob, carol]) {
    account.client.lock();
    assert.equal(await account.http.api('logout', {}), null);
    assert.equal(account.http.cookies.size, 0);
    await expectHttpStatus(() => account.http.api('me'), 401);
  }
  console.log('PASS real HTTPS integration: account/device/package retries, friend DM, MLS Welcome/text, durable exact retry/reload, three-member group removal, block/unblock, session logout.');
  console.log('Production messaging capability remains disabled. Disposable account data requires test environment teardown.');
}

function safeDiagnostic(error) {
  const codes = new Set(['ERR_ASSERTION', 'ENOTFOUND', 'ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT',
    'CERT_HAS_EXPIRED', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN',
    'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'ERR_TLS_CERT_ALTNAME_INVALID', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
    'EXISTS', 'CONFLICT', 'LOCKED', 'CORRUPT', 'AUTHENTICATION', 'NOT_FOUND', 'UNSUPPORTED',
    'INVALID_INPUT', 'STORAGE', 'TEST_DISK_FAILURE']);
  const status = Number.isInteger(error?.status) && error.status >= 100 && error.status <= 599
    ? ` HTTP=${error.status}` : '';
  const code = codes.has(error?.code) ? ` code=${error.code}` : '';
  return status + code;
}

run().catch(error => {
  // Never print raw assertion errors: they can contain cookies, private state or request bodies.
  console.error(`FAIL real HTTPS integration during ${stage}.${safeDiagnostic(error)} Credentials and cryptographic payloads are intentionally omitted.`);
  process.exitCode = 1;
});
