/**
 * Local encrypted vault. No passphrase, raw key, MLS state or history is sent to
 * a server or placed in localStorage. Legacy passphrase mode uses PBKDF2 to wrap
 * a random data key. browser(account) instead persists a nonextractable CryptoKey
 * in IndexedDB for automatic sign-in; it does NOT protect against browser-profile
 * theft or same-origin script access. Login is not a cryptographic key wrapper.
 *
 * create(account, passphrase)/open(account, passphrase) unlock this instance.
 * exists(account) only checks for a local header. read(key) returns null or
 * { revision, value }. write(key, value, expectedRevision) returns the next
 * revision; use 0 to insert and the last read revision to update. Accounts and
 * record keys are canonical lower-case UUIDs. lock() is synchronous and fences
 * pending operations; call it on logout before changing the active account.
 *
 * Store each group's encoded MLS state, cursor, outbox and history together in
 * ONE value (e.g. {version: 1, state: Uint8Array, cursor: BigInt, outbox, history}).
 * A write replaces that entire snapshot atomically. The caller must hold a Web
 * Lock across its read/MLS transition/write, not just around write(). Revision
 * comparison remains mandatory even with that lock. Crypto never runs in an
 * IndexedDB transaction. This module does not provide recovery or replacement.
 *
 * For tests, new Vault({crypto, storage}) accepts a WebCrypto implementation and
 * an adapter implementing getHeader(account), getRecord(account,key),
 * createHeader(account,header,signal), compareAndSwap(account,key,record,expected,
 * signal). Adapter writes MUST check the AbortSignal through commit and compare
 * revisions atomically; get methods return detached snapshots. Do not substitute
 * a network or plaintext-payload adapter in production.
 */

const VERSION = 1;
const ITERATIONS = 600_000;
const MAX_BYTES = 4 * 1024 * 1024;
const MAX_DEPTH = 64;
const MAX_NODES = 100_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export class VaultError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
  }
}

function fail(code, message) { throw new VaultError(code, message); }
function checkId(value) {
  if (typeof value !== 'string' || !UUID.test(value)) fail('INVALID_INPUT', 'Expected a canonical UUID');
}
function checkPassphrase(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 4096) {
    fail('INVALID_INPUT', 'Passphrase must contain 1 to 4096 characters');
  }
}
function checkRevision(value) {
  if (!Number.isSafeInteger(value) || value < 0 || value >= Number.MAX_SAFE_INTEGER) {
    fail('INVALID_INPUT', 'Invalid revision');
  }
}
function shape(value, fields) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype ||
      Object.keys(value).length !== fields.length ||
      !fields.every(field => Object.hasOwn(value, field))) fail('CORRUPT', 'Invalid vault envelope');
}
function bytes(value, min, max = min) {
  if (!(value instanceof Uint8Array) || value.length < min || value.length > max) {
    fail('CORRUPT', 'Invalid vault bytes');
  }
}
function checkHeader(header, account) {
  if (header?.mode === 'browser') {
    shape(header, ['version', 'account', 'mode', 'dataKey']);
    const key = header.dataKey;
    if (header.version !== VERSION || header.account !== account || !key ||
        key.type !== 'secret' || key.extractable !== false || key.algorithm?.name !== 'AES-GCM' ||
        key.algorithm.length !== 256 || key.usages.length !== 2 ||
        !key.usages.includes('encrypt') || !key.usages.includes('decrypt')) fail('CORRUPT', 'Invalid browser key');
    return;
  }
  shape(header, ['version', 'account', 'kdf', 'salt', 'nonce', 'wrappedKey']);
  if (header.version !== VERSION || header.account !== account) fail('CORRUPT', 'Wrong vault version or account');
  shape(header.kdf, ['name', 'hash', 'iterations']);
  // Never let untrusted persisted parameters control an unbounded KDF operation.
  if (header.kdf.name !== 'PBKDF2' || header.kdf.hash !== 'SHA-256' || header.kdf.iterations !== ITERATIONS) {
    fail('CORRUPT', 'Unsupported KDF parameters');
  }
  bytes(header.salt, 16);
  bytes(header.nonce, 12);
  bytes(header.wrappedKey, 48);
}
function checkRecord(record, account, key) {
  shape(record, ['version', 'account', 'key', 'revision', 'nonce', 'ciphertext']);
  if (record.version !== VERSION || record.account !== account || record.key !== key ||
      !Number.isSafeInteger(record.revision) || record.revision < 1) fail('CORRUPT', 'Invalid record identity or revision');
  bytes(record.nonce, 12);
  bytes(record.ciphertext, 17, MAX_BYTES + 16);
}
function aad(kind, account, key = '', revision = 0, salt = null) {
  return encoder.encode(JSON.stringify(['private-chat-vault', VERSION, kind, account, key, revision,
    salt ? Array.from(salt) : null, kind === 'wrap' ? ['PBKDF2', 'SHA-256', ITERATIONS] : null]));
}

// Every value is tagged, including ordinary arrays/objects, so user objects
// cannot collide with byte/bigint tags. Unsupported/lossy JSON values are errors.
function encode(value) {
  let nodes = 0;
  let budget = 0;
  const accountBytes = length => {
    budget += length;
    if (budget > MAX_BYTES) fail('INVALID_INPUT', 'Encoded value is too large');
  };
  const ancestors = new Set();
  function visit(item, depth) {
    if (++nodes > MAX_NODES || depth > MAX_DEPTH) fail('INVALID_INPUT', 'Value is too complex');
    accountBytes(8);
    if (item === null) return ['null'];
    if (typeof item === 'boolean') return ['boolean', item];
    if (typeof item === 'string') {
      if (item.length > MAX_BYTES) fail('INVALID_INPUT', 'String is too large');
      accountBytes(encoder.encode(JSON.stringify(item)).length);
      return ['string', item];
    }
    if (typeof item === 'number' && Number.isFinite(item) && !Object.is(item, -0)) return ['number', item];
    if (typeof item === 'bigint') {
      const decimal = item.toString();
      if (decimal.length > 1024) fail('INVALID_INPUT', 'BigInt is too large');
      accountBytes(decimal.length);
      return ['bigint', decimal];
    }
    if (item instanceof Uint8Array) {
      if (item.length > MAX_BYTES / 4) fail('INVALID_INPUT', 'Byte array is too large');
      accountBytes(item.length * 4);
      return ['bytes', Array.from(item)];
    }
    if (!item || typeof item !== 'object' || ancestors.has(item)) fail('INVALID_INPUT', 'Unsupported or cyclic value');
    if (Reflect.ownKeys(item).some(key => typeof key !== 'string')) fail('INVALID_INPUT', 'Symbol keys are unsupported');
    ancestors.add(item);
    let result;
    if (Array.isArray(item)) {
      if (item.length > MAX_NODES || Object.keys(item).length !== item.length ||
          Object.keys(item).some((key, index) => key !== String(index))) fail('INVALID_INPUT', 'Sparse or decorated array');
      if (Reflect.ownKeys(item).length !== item.length + 1) fail('INVALID_INPUT', 'Invalid array properties');
      result = ['array', Array.from({ length: item.length }, (_, index) => {
        const descriptor = Object.getOwnPropertyDescriptor(item, String(index));
        if (!Object.hasOwn(descriptor, 'value')) fail('INVALID_INPUT', 'Accessors are unsupported');
        return visit(descriptor.value, depth + 1);
      })];
    } else {
      if (Object.getPrototypeOf(item) !== Object.prototype && Object.getPrototypeOf(item) !== null) {
        fail('INVALID_INPUT', 'Only plain objects are supported');
      }
      const keys = Object.keys(item);
      if (Reflect.ownKeys(item).length !== keys.length || keys.length > MAX_NODES) fail('INVALID_INPUT', 'Invalid object properties');
      result = ['object', keys.map(key => {
        if (key.length > MAX_BYTES) fail('INVALID_INPUT', 'Object key is too large');
        accountBytes(encoder.encode(JSON.stringify(key)).length);
        const descriptor = Object.getOwnPropertyDescriptor(item, key);
        if (!Object.hasOwn(descriptor, 'value')) fail('INVALID_INPUT', 'Accessors are unsupported');
        return [key, visit(descriptor.value, depth + 1)];
      })];
    }
    ancestors.delete(item);
    return result;
  }
  const result = encoder.encode(JSON.stringify(visit(value, 0)));
  if (result.length > MAX_BYTES) fail('INVALID_INPUT', 'Encoded value is too large');
  return result;
}
function decode(plaintext) {
  let nodes = 0;
  function visit(node, depth) {
    if (++nodes > MAX_NODES || depth > MAX_DEPTH || !Array.isArray(node)) fail('CORRUPT', 'Invalid encoded value');
    const [tag, value] = node;
    if (tag === 'null' && node.length === 1) return null;
    if (node.length !== 2) fail('CORRUPT', 'Invalid codec tuple');
    if (tag === 'boolean' && typeof value === 'boolean') return value;
    if (tag === 'string' && typeof value === 'string') return value;
    if (tag === 'number' && typeof value === 'number' && Number.isFinite(value) && !Object.is(value, -0)) return value;
    if (tag === 'bigint' && typeof value === 'string' && value.length <= 1024 && /^(0|[1-9][0-9]*|-[1-9][0-9]*)$/.test(value)) return BigInt(value);
    if (tag === 'bytes' && Array.isArray(value) && value.length <= MAX_BYTES / 4 &&
        value.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255)) return Uint8Array.from(value);
    if (tag === 'array' && Array.isArray(value) && value.length <= MAX_NODES) return value.map(child => visit(child, depth + 1));
    if (tag === 'object' && Array.isArray(value) && value.length <= MAX_NODES) {
      const result = {};
      for (const pair of value) {
        if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== 'string' || Object.hasOwn(result, pair[0])) {
          fail('CORRUPT', 'Invalid object entry');
        }
        Object.defineProperty(result, pair[0], { value: visit(pair[1], depth + 1), enumerable: true, writable: true, configurable: true });
      }
      return result;
    }
    fail('CORRUPT', 'Unknown or invalid codec tag');
  }
  try { return visit(JSON.parse(decoder.decode(plaintext)), 0); }
  catch (error) {
    if (error instanceof VaultError) throw error;
    fail('CORRUPT', 'Malformed encrypted JSON');
  }
}

function locked(signal) {
  if (signal.aborted) fail('LOCKED', 'Vault is locked');
}

class IndexedDBStorage {
  constructor(indexedDB) { this.indexedDB = indexedDB; this.connection = null; }
  async database() {
    if (!this.connection) {
      this.connection = new Promise((resolve, reject) => {
        const request = this.indexedDB.open('private-chat-encrypted-vault', VERSION);
        let blocked = false;
        request.onupgradeneeded = () => {
          const db = request.result;
          db.createObjectStore('headers', { keyPath: 'account' });
          db.createObjectStore('records', { keyPath: ['account', 'key'] });
        };
        request.onerror = () => { this.connection = null; reject(request.error); };
        request.onblocked = () => {
          blocked = true;
          this.connection = null;
          reject(new VaultError('STORAGE', 'Vault database upgrade is blocked'));
        };
        request.onsuccess = () => {
          const db = request.result;
          if (blocked) { db.close(); return; }
          db.onversionchange = () => { db.close(); this.connection = null; };
          resolve(db);
        };
      });
    }
    return this.connection;
  }
  async transaction(storeName, mode, signal, action) {
    const db = await this.database();
    if (signal) locked(signal);
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, mode);
      const store = tx.objectStore(storeName);
      let result;
      let failure;
      const abort = () => {
        failure = new VaultError('LOCKED', 'Vault is locked');
        try { tx.abort(); } catch { /* Already committed transactions cannot be undone. */ }
      };
      const cleanup = () => signal?.removeEventListener('abort', abort);
      tx.oncomplete = () => { cleanup(); resolve(result); };
      tx.onabort = () => { cleanup(); reject(failure || tx.error || new VaultError('STORAGE', 'Vault transaction aborted')); };
      tx.onerror = () => { /* onabort is the single rejection path. */ };
      signal?.addEventListener('abort', abort, { once: true });
      const rejectTransaction = error => { failure = error; tx.abort(); };
      try { action(store, value => { result = value; }, rejectTransaction); }
      catch (error) { rejectTransaction(error); }
    });
  }
  getHeader(account) {
    return this.transaction('headers', 'readonly', null, (store, done) => {
      const request = store.get(account);
      request.onsuccess = () => done(request.result ?? null);
    });
  }
  getRecord(account, key) {
    return this.transaction('records', 'readonly', null, (store, done) => {
      const request = store.get([account, key]);
      request.onsuccess = () => done(request.result ?? null);
    });
  }
  createHeader(account, header, signal) {
    return this.transaction('headers', 'readwrite', signal, (store, done, abort) => {
      const request = store.get(account);
      request.onsuccess = () => {
        if (request.result !== undefined) return abort(new VaultError('EXISTS', 'Vault already exists'));
        store.add(header);
        done(undefined);
      };
    });
  }
  rememberHeader(account, header, signal) {
    return this.transaction('headers', 'readwrite', signal, (store, done) => {
      store.put(header); done(undefined);
    });
  }
  compareAndSwap(account, key, record, expected, signal) {
    return this.transaction('records', 'readwrite', signal, (store, done, abort) => {
      const request = store.get([account, key]);
      request.onsuccess = () => {
        try {
          const previous = request.result;
          if (previous !== undefined) checkRecord(previous, account, key);
          if ((previous?.revision ?? 0) !== expected) fail('CONFLICT', 'Stale vault revision');
          locked(signal);
          store.put(record);
          done(undefined);
        } catch (error) { abort(error); }
      };
    });
  }
}

export class Vault {
  #crypto;
  #storage;
  #session = null;
  #controller = null;
  #generation = 0;
  constructor({ crypto = globalThis.crypto, storage } = {}) {
    this.#crypto = crypto;
    this.#storage = storage ?? (globalThis.indexedDB ? new IndexedDBStorage(globalThis.indexedDB) : null);
  }
  supports() { return Boolean(this.#crypto?.subtle && this.#crypto?.getRandomValues && this.#storage); }
  lock() {
    this.#generation++;
    this.#session = null;
    this.#controller?.abort();
    this.#controller = null;
  }
  #start(account, passphrase) {
    checkId(account);
    checkPassphrase(passphrase);
    if (!this.supports()) fail('UNSUPPORTED', 'WebCrypto and IndexedDB are required');
    this.lock();
    const controller = new AbortController();
    this.#controller = controller;
    return { generation: this.#generation, signal: controller.signal };
  }
  #check(operation) {
    locked(operation.signal);
    if (operation.generation !== this.#generation) fail('LOCKED', 'Vault operation belongs to an old session');
  }
  #active() {
    if (!this.#session) fail('LOCKED', 'Vault is locked');
    return { ...this.#session, generation: this.#generation, signal: this.#controller.signal };
  }
  #random(length) { return this.#crypto.getRandomValues(new Uint8Array(length)); }
  async #wrappingKey(passphrase, salt, operation) {
    const encoded = encoder.encode(passphrase);
    let material;
    try { material = await this.#crypto.subtle.importKey('raw', encoded, 'PBKDF2', false, ['deriveKey']); }
    finally { encoded.fill(0); }
    this.#check(operation);
    const key = await this.#crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', iterations: ITERATIONS, salt },
      material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    this.#check(operation);
    return key;
  }
  async browser(account) {
    const operation = this.#start(account, 'browser-managed');
    try {
      let header = await this.#storage.getHeader(account);
      this.#check(operation);
      if (header === null) {
        const dataKey = await this.#crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
        this.#check(operation);
        try {
          await this.#storage.createHeader(account, { version: VERSION, account, mode: 'browser', dataKey }, operation.signal);
        } catch (error) {
          if (error.code !== 'EXISTS') throw error;
        }
        this.#check(operation);
        header = await this.#storage.getHeader(account);
        this.#check(operation);
      }
      checkHeader(header, account);
      if (header.mode !== 'browser') fail('LEGACY_PASSPHRASE', 'Existing vault needs its original passphrase once');
      this.#session = { account, dataKey: header.dataKey };
      return this;
    } catch (error) {
      if (operation.generation === this.#generation) this.lock();
      throw error;
    }
  }
  async create(account, passphrase) {
    const operation = this.#start(account, passphrase);
    let raw;
    try {
      const existing = await this.#storage.getHeader(account);
      this.#check(operation);
      if (existing !== null) fail('EXISTS', 'Vault already exists');
      const salt = this.#random(16);
      const wrappingKey = await this.#wrappingKey(passphrase, salt, operation);
      passphrase = null;
      raw = this.#random(32);
      const dataKey = await this.#crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
      this.#check(operation);
      const nonce = this.#random(12);
      const wrappedKey = new Uint8Array(await this.#crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad('wrap', account, '', 0, salt), tagLength: 128 }, wrappingKey, raw));
      raw.fill(0);
      this.#check(operation);
      const header = { version: VERSION, account, kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: ITERATIONS }, salt, nonce, wrappedKey };
      await this.#storage.createHeader(account, header, operation.signal);
      this.#check(operation);
      this.#session = { account, dataKey };
      return this;
    } catch (error) {
      if (operation.generation === this.#generation) this.lock();
      throw error;
    } finally { raw?.fill(0); passphrase = null; }
  }
  async open(account, passphrase) {
    const operation = this.#start(account, passphrase);
    let raw;
    try {
      const header = await this.#storage.getHeader(account);
      this.#check(operation);
      if (header === null) fail('NOT_FOUND', 'Vault does not exist');
      checkHeader(header, account);
      const wrappingKey = await this.#wrappingKey(passphrase, header.salt, operation);
      passphrase = null;
      try {
        raw = new Uint8Array(await this.#crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: header.nonce, additionalData: aad('wrap', account, '', 0, header.salt), tagLength: 128 }, wrappingKey, header.wrappedKey));
      } catch {
        this.#check(operation);
        fail('AUTHENTICATION', 'Wrong passphrase or damaged vault');
      }
      this.#check(operation);
      bytes(raw, 32);
      const dataKey = await this.#crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
      raw.fill(0);
      this.#check(operation);
      this.#session = { account, dataKey };
      return this;
    } catch (error) {
      if (operation.generation === this.#generation) this.lock();
      throw error;
    } finally { raw?.fill(0); passphrase = null; }
  }
  async rememberBrowser() {
    const operation = this.#active();
    if (!this.#storage.rememberHeader) fail('UNSUPPORTED', 'Browser key storage unavailable');
    await this.#storage.rememberHeader(operation.account, {
      version: VERSION, account: operation.account, mode: 'browser', dataKey: operation.dataKey
    }, operation.signal);
    this.#check(operation);
  }
  async exists(account) {
    checkId(account);
    if (!this.supports()) fail('UNSUPPORTED', 'WebCrypto and IndexedDB are required');
    const header = await this.#storage.getHeader(account);
    if (header === null) return false;
    checkHeader(header, account);
    return true;
  }
  async read(key) {
    checkId(key);
    const operation = this.#active();
    const record = await this.#storage.getRecord(operation.account, key);
    this.#check(operation);
    if (record === null) return null;
    checkRecord(record, operation.account, key);
    let plaintext;
    try {
      try {
        plaintext = new Uint8Array(await this.#crypto.subtle.decrypt({ name: 'AES-GCM', iv: record.nonce,
          additionalData: aad('record', operation.account, key, record.revision), tagLength: 128 }, operation.dataKey, record.ciphertext));
      } catch {
        this.#check(operation);
        fail('CORRUPT', 'Record authentication failed');
      }
      this.#check(operation);
      return { revision: record.revision, value: decode(plaintext) };
    } finally { plaintext?.fill(0); }
  }
  async write(key, value, expectedRevision) {
    checkId(key);
    checkRevision(expectedRevision);
    const operation = this.#active();
    const plaintext = encode(value);
    const revision = expectedRevision + 1;
    const nonce = this.#random(12);
    let ciphertext;
    try {
      ciphertext = new Uint8Array(await this.#crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce,
        additionalData: aad('record', operation.account, key, revision), tagLength: 128 }, operation.dataKey, plaintext));
    } finally { plaintext.fill(0); }
    this.#check(operation);
    const record = { version: VERSION, account: operation.account, key, revision, nonce, ciphertext };
    await this.#storage.compareAndSwap(operation.account, key, record, expectedRevision, operation.signal);
    this.#check(operation);
    return revision;
  }
}

const vault = new Vault();
export default vault;
export const supports = () => vault.supports();
export const create = (account, passphrase) => vault.create(account, passphrase);
export const open = (account, passphrase) => vault.open(account, passphrase);
export const exists = account => vault.exists(account);
export const read = key => vault.read(key);
export const write = (key, value, expectedRevision) => vault.write(key, value, expectedRevision);
export const lock = () => vault.lock();
