import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { Vault } from '../src/vault.js';

const ACCOUNT = '11111111-1111-4111-8111-111111111111';
const OTHER = '22222222-2222-4222-8222-222222222222';
const GROUP = '33333333-3333-4333-8333-333333333333';
const GROUP2 = '44444444-4444-4444-8444-444444444444';
const PASSWORD = 'a separate local vault passphrase';
const clone = value => structuredClone(value);
const errorCode = code => error => error.code === code;
const deferred = () => {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
};

// Test double only: commits contain no awaits between comparison and mutation.
// Production IndexedDB's equivalent comparison and put run in one transaction.
class MemoryStorage {
  headers = new Map();
  records = new Map();
  beforeCommit = null;
  beforeRead = null;
  async getHeader(account) { return clone(this.headers.get(account) ?? null); }
  async getRecord(account, key) {
    if (this.beforeRead) await this.beforeRead();
    return clone(this.records.get(`${account}/${key}`) ?? null);
  }
  async createHeader(account, header, signal) {
    if (this.beforeCommit) await this.beforeCommit();
    if (signal.aborted) throw Object.assign(new Error('Locked'), { code: 'LOCKED' });
    if (this.headers.has(account)) throw Object.assign(new Error('Exists'), { code: 'EXISTS' });
    this.headers.set(account, clone(header));
  }
  async rememberHeader(account, header, signal) {
    if (signal.aborted) throw Object.assign(new Error('Locked'), { code: 'LOCKED' });
    this.headers.set(account, clone(header));
  }
  async compareAndSwap(account, key, record, expected, signal) {
    if (this.beforeCommit) await this.beforeCommit();
    if (signal.aborted) throw Object.assign(new Error('Locked'), { code: 'LOCKED' });
    const id = `${account}/${key}`;
    if ((this.records.get(id)?.revision ?? 0) !== expected) {
      throw Object.assign(new Error('Conflict'), { code: 'CONFLICT' });
    }
    this.records.set(id, clone(record));
  }
}
const setup = () => {
  const storage = new MemoryStorage();
  return { storage, vault: new Vault({ storage, crypto: webcrypto }) };
};
const stored = storage => storage.records.get(`${ACCOUNT}/${GROUP}`);

// Used ONLY to construct authenticated malformed plaintext fixtures, never
// exported by the vault. Actual runtime data keys remain non-extractable.
async function fixtureKey(storage) {
  const header = storage.headers.get(ACCOUNT);
  const material = await webcrypto.subtle.importKey('raw', new TextEncoder().encode(PASSWORD), 'PBKDF2', false, ['deriveKey']);
  const wrappingKey = await webcrypto.subtle.deriveKey({ name: 'PBKDF2', salt: header.salt,
    iterations: 600000, hash: 'SHA-256' }, material, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const additionalData = new TextEncoder().encode(JSON.stringify(['private-chat-vault', 1, 'wrap', ACCOUNT,
    '', 0, Array.from(header.salt), ['PBKDF2', 'SHA-256', 600000]]));
  const raw = new Uint8Array(await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: header.nonce,
    additionalData, tagLength: 128 }, wrappingKey, header.wrappedKey));
  try { return await webcrypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']); }
  finally { raw.fill(0); }
}
async function setPlaintext(storage, key, plaintext) {
  const record = stored(storage);
  const additionalData = new TextEncoder().encode(JSON.stringify(['private-chat-vault', 1, 'record', ACCOUNT,
    GROUP, record.revision, null, null]));
  record.nonce = webcrypto.getRandomValues(new Uint8Array(12));
  record.ciphertext = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: record.nonce,
    additionalData, tagLength: 128 }, key, typeof plaintext === 'string' ? new TextEncoder().encode(plaintext) : plaintext));
}

test('create, lock and reopen a versioned atomic group snapshot with strict codecs', async () => {
  const { vault, storage } = setup();
  assert.equal(vault.supports(), true);
  assert.equal(await vault.exists(ACCOUNT), false);
  assert.equal(await vault.create(ACCOUNT, PASSWORD), vault);
  assert.equal(await vault.exists(ACCOUNT), true);
  assert.equal(await vault.read(GROUP), null);
  const value = { version: 1, state: new Uint8Array([0, 128, 255]), cursor: 9007199254740993n,
    outbox: [{ bytes: new Uint8Array([1, 2]) }], history: [{ text: 'secret message', sequence: -123n }],
    ordinaryTags: { type: 'bigint', value: '123' }, empty: null, bool: true, decimal: 1.5 };
  assert.equal(await vault.write(GROUP, value, 0), 1);
  assert.deepEqual(await vault.read(GROUP), { revision: 1, value });
  const header = storage.headers.get(ACCOUNT);
  assert.deepEqual(header.kdf, { name: 'PBKDF2', hash: 'SHA-256', iterations: 600000 });
  assert.equal(header.wrappedKey.length, 48);
  assert.equal(header.salt.length, 16);
  assert.equal(header.nonce.length, 12);
  assert.equal(stored(storage).nonce.length, 12);
  assert.equal(JSON.stringify(stored(storage)).includes('secret message'), false);
  assert.deepEqual(Object.keys(stored(storage)).sort(), ['account', 'ciphertext', 'key', 'nonce', 'revision', 'version']);
  vault.lock();
  await assert.rejects(vault.read(GROUP), errorCode('LOCKED'));
  await assert.rejects(vault.write(GROUP, value, 1), errorCode('LOCKED'));
  await vault.open(ACCOUNT, PASSWORD);
  assert.deepEqual(await vault.read(GROUP), { revision: 1, value });
  const originalNonce = clone(stored(storage).nonce);
  const next = { ...value, cursor: value.cursor + 1n, outbox: [], history: [...value.history, { text: 'new' }] };
  assert.equal(await vault.write(GROUP, next, 1), 2);
  assert.notDeepEqual(stored(storage).nonce, originalNonce);
  assert.deepEqual(await vault.read(GROUP), { revision: 2, value: next });
});

test('wrong passphrase, missing vault and duplicate create never unlock', async () => {
  const { vault } = setup();
  await assert.rejects(vault.open(ACCOUNT, PASSWORD), errorCode('NOT_FOUND'));
  await vault.create(ACCOUNT, PASSWORD);
  await assert.rejects(vault.create(ACCOUNT, 'different'), errorCode('EXISTS'));
  await assert.rejects(vault.read(GROUP), errorCode('LOCKED'));
  await assert.rejects(vault.open(ACCOUNT, 'wrong password'), errorCode('AUTHENTICATION'));
  await assert.rejects(vault.read(GROUP), errorCode('LOCKED'));
  await vault.open(ACCOUNT, PASSWORD);
});

test('corrupt KDF parameters and header lengths reject before expensive crypto', async () => {
  const { vault, storage } = setup();
  await vault.create(ACCOUNT, PASSWORD);
  const header = clone(storage.headers.get(ACCOUNT));
  const noCrypto = { getRandomValues: webcrypto.getRandomValues.bind(webcrypto),
    subtle: new Proxy({}, { get() { throw new Error('Crypto must not be called'); } }) };
  const reader = new Vault({ storage, crypto: noCrypto });
  const mutations = [
    h => { h.kdf.iterations = Number.MAX_SAFE_INTEGER; },
    h => { h.kdf.iterations = 1; },
    h => { h.kdf.iterations = '600000'; },
    h => { h.kdf.hash = 'SHA-1'; },
    h => { h.kdf.name = 'scrypt'; },
    h => { h.kdf.extra = true; },
    h => { h.version = 2; },
    h => { h.salt = new Uint8Array(15); },
    h => { h.nonce = new Uint8Array(13); },
    h => { h.wrappedKey = new Uint8Array(49); },
    h => { h.extra = true; },
  ];
  for (const mutate of mutations) {
    const damaged = clone(header);
    mutate(damaged);
    storage.headers.set(ACCOUNT, damaged);
    await assert.rejects(reader.open(ACCOUNT, PASSWORD), errorCode('CORRUPT'));
  }
});

test('account, record key, version, revision, salt and ciphertext are authenticated', async () => {
  const { vault, storage } = setup();
  await vault.create(ACCOUNT, PASSWORD);
  await vault.write(GROUP, { secret: 'private' }, 0);
  const header = clone(storage.headers.get(ACCOUNT));
  storage.headers.set(OTHER, { ...clone(header), account: OTHER });
  await assert.rejects(vault.open(OTHER, PASSWORD), errorCode('AUTHENTICATION'));
  storage.headers.set(ACCOUNT, { ...clone(header), salt: webcrypto.getRandomValues(new Uint8Array(16)) });
  await assert.rejects(vault.open(ACCOUNT, PASSWORD), errorCode('AUTHENTICATION'));
  storage.headers.set(ACCOUNT, header);
  await vault.open(ACCOUNT, PASSWORD);
  const record = clone(stored(storage));
  for (const mutate of [r => { r.revision++; }, r => { r.ciphertext[0] ^= 1; },
    r => { r.nonce[0] ^= 1; }, r => { r.version++; }, r => { r.account = OTHER; },
    r => { r.ciphertext = new Uint8Array(4 * 1024 * 1024 + 17); }]) {
    const damaged = clone(record);
    mutate(damaged);
    storage.records.set(`${ACCOUNT}/${GROUP}`, damaged);
    await assert.rejects(vault.read(GROUP), errorCode('CORRUPT'));
  }
  storage.records.set(`${ACCOUNT}/${GROUP2}`, { ...clone(record), key: GROUP2 });
  await assert.rejects(vault.read(GROUP2), errorCode('CORRUPT'));
});

test('optimistic compare prevents stale snapshots and simultaneous updates', async () => {
  const { vault, storage } = setup();
  await vault.create(ACCOUNT, PASSWORD);
  const other = new Vault({ storage, crypto: webcrypto });
  await other.open(ACCOUNT, PASSWORD);
  await vault.write(GROUP, { state: 0 }, 0);
  const results = await Promise.allSettled([
    vault.write(GROUP, { state: 1 }, 1), other.write(GROUP, { state: 2 }, 1),
  ]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal(results.find(result => result.status === 'rejected').reason.code, 'CONFLICT');
  await assert.rejects(vault.write(GROUP, { state: 3 }, 0), errorCode('CONFLICT'));
  assert.equal((await vault.read(GROUP)).revision, 2);
});

test('lock aborts pending commits and fences reads and subsequent unlock', async () => {
  const { vault, storage } = setup();
  await vault.create(ACCOUNT, PASSWORD);
  await vault.write(GROUP, { state: 1 }, 0);
  const entered = deferred();
  const release = deferred();
  storage.beforeCommit = async () => { entered.resolve(); await release.promise; };
  const write = vault.write(GROUP, { state: 2 }, 1);
  const rejectedWrite = assert.rejects(write, errorCode('LOCKED'));
  await entered.promise;
  vault.lock();
  storage.beforeCommit = null;
  await vault.open(ACCOUNT, PASSWORD);
  release.resolve();
  await rejectedWrite;
  assert.deepEqual(await vault.read(GROUP), { revision: 1, value: { state: 1 } });
  const readEntered = deferred();
  const readRelease = deferred();
  storage.beforeRead = async () => { readEntered.resolve(); await readRelease.promise; };
  const read = vault.read(GROUP);
  const rejectedRead = assert.rejects(read, errorCode('LOCKED'));
  await readEntered.promise;
  vault.lock();
  storage.beforeRead = null;
  readRelease.resolve();
  await rejectedRead;
});

test('lock during encryption does not even reach the storage commit', async () => {
  const { vault: creator, storage } = setup();
  await creator.create(ACCOUNT, PASSWORD);
  const entered = deferred();
  const release = deferred();
  const crypto = { getRandomValues: webcrypto.getRandomValues.bind(webcrypto),
    subtle: new Proxy(webcrypto.subtle, { get(target, property) {
      if (property === 'encrypt') return async (...args) => {
        entered.resolve(); await release.promise; return target.encrypt(...args);
      };
      const method = target[property];
      return typeof method === 'function' ? method.bind(target) : method;
    } }) };
  const vault = new Vault({ storage, crypto });
  await vault.open(ACCOUNT, PASSWORD);
  const pending = vault.write(GROUP, { secret: 'never persisted' }, 0);
  const rejection = assert.rejects(pending, errorCode('LOCKED'));
  await entered.promise;
  vault.lock();
  release.resolve();
  await rejection;
  assert.equal(storage.records.size, 0);
});

test('lock during create prevents a late header or unlocked session', async () => {
  const { vault, storage } = setup();
  const entered = deferred();
  const release = deferred();
  storage.beforeCommit = async () => { entered.resolve(); await release.promise; };
  const pending = vault.create(ACCOUNT, PASSWORD);
  const rejected = assert.rejects(pending, errorCode('LOCKED'));
  await entered.promise;
  vault.lock();
  release.resolve();
  await rejected;
  assert.equal(await vault.exists(ACCOUNT), false);
  await assert.rejects(vault.read(GROUP), errorCode('LOCKED'));
});

test('input bounds, UUIDs, unsupported JSON and cyclic values reject', async () => {
  const { vault } = setup();
  for (const id of ['', '../path', 'not-uuid', ACCOUNT.toUpperCase().replace('11111111', 'AAAAAAAA')]) {
    await assert.rejects(vault.exists(id), errorCode('INVALID_INPUT'));
  }
  for (const password of ['', null, 'x'.repeat(4097)]) {
    await assert.rejects(vault.create(ACCOUNT, password), errorCode('INVALID_INPUT'));
  }
  await vault.create(ACCOUNT, PASSWORD);
  const cycle = {}; cycle.self = cycle;
  const deep = {}; let cursor = deep;
  for (let i = 0; i < 70; i++) { cursor.next = {}; cursor = cursor.next; }
  const getter = Object.defineProperty({}, 'secret', { enumerable: true, get() { throw new Error('Must not invoke'); } });
  for (const value of [undefined, NaN, Infinity, -0, new Date(), new Map(), () => {}, cycle, deep,
    getter, [1, , 3], { [Symbol('key')]: 1 }, 'x'.repeat(4 * 1024 * 1024 + 1),
    new Uint8Array(4 * 1024 * 1024), BigInt('1'.repeat(1025))]) {
    await assert.rejects(vault.write(GROUP, value, 0), errorCode('INVALID_INPUT'));
  }
  for (const revision of [undefined, -1, 0.5, '0', Number.MAX_SAFE_INTEGER]) {
    await assert.rejects(vault.write(GROUP, {}, revision), errorCode('INVALID_INPUT'));
  }
  const unusual = JSON.parse('{"__proto__":{"polluted":true},"constructor":"safe"}');
  await vault.write(GROUP, unusual, 0);
  const decoded = (await vault.read(GROUP)).value;
  assert.deepEqual(decoded, unusual);
  assert.equal({}.polluted, undefined);
});

test('authenticated plaintext is still strictly parsed, bounded and type checked', async () => {
  const { vault, storage } = setup();
  await vault.create(ACCOUNT, PASSWORD);
  await vault.write(GROUP, {}, 0);
  const key = await fixtureKey(storage);
  const deeplyNested = ' ["array",'.repeat(70) + '["null"]' + ']'.repeat(70);
  const malformed = ['{', 'null', '["mystery",0]', '["null",0]', '["bytes",[256]]',
    '["bytes",[-1]]', '["bytes",[1.5]]', '["bigint","01"]', '["bigint","-0"]',
    '["bigint","' + '1'.repeat(1025) + '"]', '["number",1e400]',
    '["object",[["same",["null"]],["same",["null"]]]]', '["object",[[3,["null"]]]]',
    '["boolean",1]', deeplyNested, new Uint8Array([255, 254])];
  for (const text of malformed) {
    await setPlaintext(storage, key, text);
    await assert.rejects(vault.read(GROUP), errorCode('CORRUPT'));
  }
});

test('pending open cannot resurrect or lock a newer session', async () => {
  const { storage, vault: creator } = setup();
  await creator.create(ACCOUNT, PASSWORD);
  const entered = deferred();
  const release = deferred();
  let pause = true;
  const crypto = { getRandomValues: webcrypto.getRandomValues.bind(webcrypto),
    subtle: new Proxy(webcrypto.subtle, { get(target, property) {
      if (property === 'deriveKey') return async (...args) => {
        if (pause) { pause = false; entered.resolve(); await release.promise; }
        return target.deriveKey(...args);
      };
      const method = target[property];
      return typeof method === 'function' ? method.bind(target) : method;
    } }) };
  const vault = new Vault({ storage, crypto });
  const pending = vault.open(ACCOUNT, PASSWORD);
  const rejection = assert.rejects(pending, errorCode('LOCKED'));
  await entered.promise;
  vault.lock();
  await vault.open(ACCOUNT, PASSWORD);
  release.resolve();
  await rejection;
  assert.equal(await vault.write(GROUP, { state: 'new session' }, 0), 1);
});

test('unsupported environment fails explicitly without installing a fallback', async () => {
  const vault = new Vault({ crypto: null, storage: new MemoryStorage() });
  assert.equal(vault.supports(), false);
  await assert.rejects(vault.create(ACCOUNT, PASSWORD), errorCode('UNSUPPORTED'));
});

test('browser-managed nonextractable key opens automatically after logout and reload', async () => {
  const { storage, vault } = setup();
  await vault.browser(ACCOUNT);
  await vault.write(GROUP, { text: 'automatic browser history' }, 0);
  const header = storage.headers.get(ACCOUNT);
  assert.equal(header.mode, 'browser');
  assert.equal(header.dataKey.extractable, false);
  await assert.rejects(() => webcrypto.subtle.exportKey('raw', header.dataKey));
  vault.lock();
  await assert.rejects(() => vault.read(GROUP), errorCode('LOCKED'));
  const reloaded = new Vault({ storage, crypto: webcrypto });
  await reloaded.browser(ACCOUNT);
  assert.equal((await reloaded.read(GROUP)).value.text, 'automatic browser history');
  await reloaded.browser(OTHER);
  assert.equal(await reloaded.read(GROUP), null);
});

test('existing passphrase vault migrates only after explicit successful unlock without resetting history', async () => {
  const { storage, vault } = setup();
  await vault.create(ACCOUNT, PASSWORD);
  await vault.write(GROUP, { text: 'preserved history' }, 0);
  vault.lock();
  await assert.rejects(() => vault.browser(ACCOUNT), errorCode('LEGACY_PASSPHRASE'));
  await vault.open(ACCOUNT, PASSWORD);
  await vault.rememberBrowser();
  vault.lock();
  await vault.browser(ACCOUNT);
  assert.equal((await vault.read(GROUP)).value.text, 'preserved history');
});
