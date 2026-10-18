import * as mls from './mls.js';
import { Vault } from './vault.js';

const READINESS_ATTEMPTS = 3;
const SEND_ATTEMPTS = 3;
// Server ciphertext for application messages expires after 14 days. Local
// decrypted copies follow the same retention so every device converges.
const RETENTION_MS = 14 * 24 * 60 * 60 * 1000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const toBase64 = bytes => {
  let text = '';
  for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(text);
};
export const fromBase64 = text => {
  if (typeof text !== 'string' || text.length > 6 * 1024 * 1024 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) throw new Error('Invalid encoded messaging data');
  const bytes = Uint8Array.from(atob(text), c => c.charCodeAt(0));
  if (toBase64(bytes) !== text) throw new Error('Noncanonical encoded messaging data');
  return bytes;
};
const pinsOf = roster => roster.map(p => ({ accountId: p.account_id, deviceId: p.device_id, signatureKey: fromBase64(p.signature_key) }));
const wireRoster = state => mls.roster(state).map(p => ({ account_id: p.accountId, device_id: p.deviceId, signature_key: toBase64(p.signatureKey), leaf_index: p.leafIndex }));
const samePins = (a, b) => JSON.stringify(a.map(p => `${p.accountId}:${p.deviceId}:${toBase64(p.signatureKey)}`).sort()) === JSON.stringify(b.map(p => `${p.accountId}:${p.deviceId}:${toBase64(p.signatureKey)}`).sort());

// One encrypted record owns each group's state, event cursor, pending transition and local history.
// No request carrying ciphertext may begin until that record is durably written.
export class Messaging {
  constructor(api, { vault = new Vault(), locks = globalThis.navigator?.locks } = {}) {
    this.api = api;
    this.vault = vault;
    this.locks = locks;
    this.generation = 0;
    this.account = null;
    this.device = null;
  }

  get unlocked() { return Boolean(this.device); }
  async available(account) {
    if (typeof account !== 'string' || !UUID.test(account)) throw new Error('Invalid messaging account');
    const generation = this.generation;
    const live = () => { if (generation !== this.generation) throw new Error('Messaging locked'); };
    const local = await this.vault.exists(account);
    live();
    const device = await this.request('crypto/device', undefined, live);
    return { local, device };
  }

  async unlock(account, passphrase, create = false) {
    const automatic = passphrase === null;
    if (typeof account !== 'string' || !UUID.test(account) || !this.locks) throw new Error('Messaging requires IndexedDB, WebCrypto and Web Locks');
    this.lock();
    const generation = this.generation;
    const live = () => { if (generation !== this.generation) throw new Error('Messaging locked'); };
    live.account = account;
    try {
      const remote = await this.request('crypto/device', undefined, live);
      if (create && remote) throw new Error('Messaging keys are unavailable in this browser');
      live();
      if (passphrase === null) await this.vault.browser(account);
      else await this.vault[create ? 'create' : 'open'](account, passphrase);
      passphrase = null;
      live();
      this.account = account;
      await this.locks.request(`private-chat-device:${account}`, async () => {
        live();
        let record = await this.readRecord(account, live);
        if (!record) {
          if (!create && (!automatic || remote)) throw new Error('Messaging keys are unavailable in this browser');
          const device = await mls.generateDevice(account, crypto.randomUUID());
          live();
          record = await this.save(account, null, { device, packages: [], pins: [] }, live);
        }
        const device = record.value.device;
        if (device.accountId !== account) throw new Error('Messaging account identity mismatch');
        if (remote && (remote.device_id !== device.deviceId || remote.signature_key !== toBase64(device.signatureKey))) throw new Error('Messaging device identity mismatch');
        live.device = device;
        await this.request('crypto/device', { device_id: device.deviceId, signature_key: toBase64(device.signatureKey) }, live);
        await this.publishPackages(record, live);
        live();
        this.device = device;
      });
      live();
    } catch (error) {
      if (generation === this.generation) this.lock();
      throw error;
    } finally { passphrase = null; }
  }

  lock() {
    this.generation++;
    this.device = null;
    this.account = null;
    this.vault.lock();
  }

  async publishPackages(record, live) {
    live();
    const value = record.value;
    const inventory = await this.request('crypto/packages', undefined, live);
    if (!Array.isArray(inventory.packages)) throw new Error('Invalid key package inventory');
    const now = Math.floor(Date.now() / 1000);
    const usable = inventory.packages.filter(p => p.expires_at > now + 300);
    if (usable.some(p => !value.packages.some(local => local.id === p.id))) throw new Error('Private key package material is missing');
    // Unpublished batches survive a lost upload response with immutable IDs.
    // If an ack-ambiguous package was consumed meanwhile, retrying that same ID
    // is harmless: the server's identical-upload path never unburns a package.
    // Published/expired archive entries are never uploaded indiscriminately.
    const pending = value.packages.filter(p => p.publication === 'pending' && p.expires_at > now + 300);
    const existing = new Set(usable.map(p => p.id));
    const upload = pending.filter(p => !existing.has(p.id));
    const missing = Math.max(0, 8 - usable.length - upload.length);
    if (value.packages.length + missing > 512) throw new Error('Local private key package archive is full');
    for (let i = 0; i < missing; i++) {
      const kp = await mls.generatePackage(live.device);
      live();
      const p = { ...kp, id: crypto.randomUUID(), expires_at: Math.floor(Date.now() / 1000) + 7 * 86400 - 60, publication: 'pending' };
      value.packages.push(p);
      upload.push(p);
    }
    if (missing) record = await this.save(live.account, record, value, live);
    if (upload.length) {
      await this.request('crypto/packages', {
        device_id: live.device.deviceId,
        packages: upload.map(p => ({ id: p.id, bytes: toBase64(p.bytes), reference: toBase64(p.reference), expires_at: p.expires_at }))
      }, live);
    }
    // Only mark after acknowledgement; private material is always retained.
    if (pending.length || upload.length) {
      for (const p of [...pending, ...upload]) p.publication = 'published';
      await this.save(live.account, record, value, live);
    }
  }

  async pin(roster, live) {
    live();
    const incoming = pinsOf(roster);
    await this.locks.request(`private-chat-device:${live.account}`, async () => {
      live();
      const record = await this.readRecord(live.account, live);
      for (const pin of incoming) {
        const known = record.value.pins.find(p => p.accountId === pin.accountId);
        if (known && !samePins([known], [pin])) throw new Error('A participant messaging key changed');
        if (!known) record.value.pins.push(pin);
      }
      await this.save(live.account, record, record.value, live);
    });
    live();
    return incoming;
  }

  async withGroup(id, work) {
    if (typeof id !== 'string' || !UUID.test(id) || !this.unlocked) throw new Error('Unlock messaging first');
    const generation = this.generation, account = this.account, device = this.device;
    return this.locks.request(`private-chat-group:${account}:${id}`, async () => {
      const live = () => { if (generation !== this.generation || account !== this.account || device !== this.device) throw new Error('Messaging locked'); };
      live.account = account;
      live.device = device;
      live();
      const result = await work(live);
      live();
      return result;
    });
  }

  async save(id, record, value, live) {
    live();
    const revision = await this.vault.write(id, value, record?.revision ?? 0);
    live();
    return { revision, value };
  }

  async readRecord(key, live) {
    live();
    const record = await this.vault.read(key);
    live();
    return record;
  }

  // An in-flight request may finish after logout; never consume its result or
  // initiate another side effect under a newer account/session.
  async request(path, body, live) {
    live();
    try {
      const result = await this.api(path, body);
      live();
      return result;
    } catch (error) { live(); throw error; }
  }

  async snapshot(id, live) { return this.request(`conversations/${id}/crypto`, undefined, live); }

  async sync(id) {
    return this.withGroup(id, live => this.syncLocked(id, live));
  }

  async syncLocked(id, live) {
    let head = await this.snapshot(id, live);
    live();
    let record = await this.readRecord(id, live);
    if (record?.value.outbox) {
      const result = await this.resolve(id, record, live);
      record = result.record;
      head = await this.snapshot(id, live);
    }
    const processable = ['ok', 'uninitialized', 'reconciliation_required'].includes(head.status);
    if (!head.ready || !processable) return { status: processable ? 'waiting' : head.status, messages: record?.value.messages ?? [] };
    const abandoned = record?.value.abandoned ? record : null;
    if (!record || abandoned) {
      if (!head.initialized) return { status: 'initializing', messages: [], head };
      const welcome = await this.request(`conversations/${id}/crypto/welcome?device_id=${live.device.deviceId}`, undefined, live);
      live();
      if (!welcome) return { status: 'missing_keys', messages: [] };
      const own = await this.readRecord(live.account, live);
      const kp = own.value.packages.find(p => p.id === welcome.package_id);
      if (!kp) return { status: 'missing_keys', messages: [] };
      const pins = await this.pin(welcome.roster, live);
      const acceptedAt = Date.parse(welcome.created_at);
      if (!Number.isFinite(acceptedAt) || acceptedAt < 0) throw new Error('Invalid Welcome acceptance timestamp');
      const state = await mls.join(head.group_id, fromBase64(welcome.bytes), kp, pins, Math.floor(acceptedAt / 1000));
      live();
      if (state.groupContext.epoch !== BigInt(welcome.epoch)) throw new Error('Welcome epoch mismatch');
      record = await this.save(id, abandoned, { state: mls.storeState(state), pins, cursor: welcome.cursor, epoch: welcome.epoch, applied_version: welcome.roster_version, messages: [], outbox: null, burns: 0 }, live);
    }
    record = await this.trimHistory(id, record, live);
    live();
    if (head.cursor < record.value.cursor) throw new Error('Server messaging history moved backwards');
    let state = await mls.restoreState(record.value.state, record.value.pins, head.group_id);
    live();
    while (record.value.cursor < head.cursor) {
      const page = await this.request(`conversations/${id}/crypto/events?after=${record.value.cursor}`, undefined, live);
      live();
      if (!page.events.length) {
        // Everything after our cursor was expired message ciphertext. Commit and
        // init events are never purged, so no group-state transition was lost.
        head = await this.snapshot(id, live);
        live();
        record.value.cursor = head.cursor;
        record = await this.save(id, record, record.value, live);
        break;
      }
      for (const event of page.events) {
        // Cursors may jump by more than one after expired messages are removed.
        if (event.cursor <= record.value.cursor) throw new Error('Messaging history is out of order');
        if (event.device_id === live.device.deviceId) throw new Error('Local outgoing messaging state is missing');
        if (event.kind === 'application') {
          const decrypted = await mls.decrypt(state, fromBase64(event.bytes), event.device_id, event.operation_id);
          state = decrypted.state;
          record.value.messages.push({ id: event.operation_id, text: decrypted.text, account_id: decrypted.sender.accountId, device_id: decrypted.sender.deviceId, created_at: event.created_at, status: 'sent' });
        } else if (event.kind === 'commit') {
          const pins = await this.pin(event.roster, live);
          state = (await mls.receiveCommit(state, fromBase64(event.bytes), event.device_id, pins)).state;
          if (state.groupContext.epoch !== BigInt(event.epoch)) throw new Error('Commit epoch mismatch');
          record.value.pins = pins;
          record.value.applied_version = event.roster_version;
          record.value.burns = 0;
        } else throw new Error('Unexpected initialization event');
        record.value.state = mls.storeState(state);
        record.value.cursor = event.cursor;
        record.value.epoch = Number(state.groupContext.epoch);
        live();
        record = await this.save(id, record, record.value, live);
      }
      head = await this.snapshot(id, live);
      live();
    }
    live();
    if (!head.ready || !['ok', 'reconciliation_required'].includes(head.status)) return { status: head.status, messages: record.value.messages, head };
    if (head.epoch !== record.value.epoch || !samePins(pinsOf(head.roster), record.value.pins)) throw new Error('Server encryption head disagrees with verified state');
    const status = head.roster_version === record.value.applied_version ? 'ready' : 'membership';
    return { status, messages: record.value.messages, head };
  }

  async trimHistory(id, record, live) {
    live();
    const cutoff = Date.now() - RETENTION_MS;
    const kept = record.value.messages.filter(message => !message.created_at || Date.parse(message.created_at) >= cutoff);
    live();
    if (kept.length === record.value.messages.length) return record;
    record.value.messages = kept;
    return this.save(id, record, record.value, live);
  }

  async resolve(id, record, live) {
    live();
    const pending = record.value.outbox;
    let receipt;
    try {
      receipt = await this.request(`conversations/${id}/crypto/events`, pending.request, live);
    } catch (error) {
      live();
      // Only a definitive server CAS failure permits abandoning these bytes. Timeouts retain them.
      if (error.status !== 409) throw error;
      try { receipt = await this.request(`conversations/${id}/crypto/operations/${pending.request.operation_id}`, undefined, live); }
      catch (lookup) {
        live();
        if (lookup.status !== 404) throw lookup;
        if (pending.request.kind === 'init') {
          // Retain a durable abandoned marker to avoid treating the tentative group as accepted.
          record.value.state = null;
          record.value.outbox = null;
          record.value.abandoned = true;
        } else {
          record.value.outbox = null;
          if (pending.request.kind === 'application') record.value.burns++;
          record.value.messages = record.value.messages.filter(m => m.id !== pending.request.operation_id);
        }
        record = await this.save(id, record, record.value, live);
        return { record, accepted: false };
      }
    }
    live();
    const expectedEpoch = pending.request.expected_epoch + (pending.request.kind === 'application' ? 0 : 1);
    if (receipt.operation_id !== pending.request.operation_id || receipt.device_id !== live.device.deviceId ||
        receipt.bytes !== pending.request.bytes || receipt.cursor !== pending.request.expected_cursor + 1 ||
        receipt.kind !== pending.request.kind || receipt.epoch !== expectedEpoch ||
        receipt.roster_version !== pending.request.roster_version ||
        !samePins(pinsOf(receipt.roster), pinsOf(pending.request.roster))) throw new Error('Outgoing message receipt mismatch');
    if (pending.nextState) {
      record.value.state = pending.nextState;
      record.value.pins = pending.pins;
      record.value.applied_version = pending.request.roster_version;
      record.value.burns = 0;
    }
    record.value.cursor = receipt.cursor;
    record.value.epoch = receipt.epoch;
    record.value.outbox = null;
    for (const message of record.value.messages) if (message.id === receipt.operation_id) { message.status = 'sent'; message.created_at = receipt.created_at; }
    return { record: await this.save(id, record, record.value, live), accepted: true };
  }

  async ensureReady(id) {
    return this.withGroup(id, live => this.ensureReadyLocked(id, live));
  }

  async ensureReadyLocked(id, live) {
    let synced = await this.syncLocked(id, live);
    for (let attempt = 0; attempt < READINESS_ATTEMPTS; attempt++) {
      if (synced.status === 'initializing') synced = await this.initializeLocked(id, live, synced.head);
      else if (synced.status === 'membership') synced = await this.reconcileLocked(id, live, synced);
      else return synced;
      live();
      if (attempt + 1 < READINESS_ATTEMPTS) {
        // A peer may be mid-initialization under the preparation lease. Give it
        // a moment to land rather than surfacing a readiness error immediately.
        await new Promise(resolve => setTimeout(resolve, 40 * 2 ** attempt));
        live();
      }
    }
    return synced;
  }

  async prepareLocked(id, operation, live) {
    try {
      return await this.request(`conversations/${id}/crypto/prepare`, { device_id: live.device.deviceId, operation_id: operation }, live);
    } catch (error) {
      if (error.status !== 409) throw error;
      // Another coordinator owns the lease. Yield before the bounded readiness
      // loop re-syncs; no ciphertext or tentative ratchet has been produced.
      await new Promise(resolve => setTimeout(resolve, 20));
      live();
      return null;
    }
  }

  async initialize(id) {
    return this.withGroup(id, live => this.initializeLocked(id, live));
  }

  async initializeLocked(id, live, expected) {
    const existing = await this.readRecord(id, live);
    if (existing && !existing.value.abandoned) return this.syncLocked(id, live);
    expected ??= await this.snapshot(id, live);
    if (expected.initialized || !expected.ready || expected.status !== 'uninitialized') return this.syncLocked(id, live);
    const operation = crypto.randomUUID();
    const prepared = await this.prepareLocked(id, operation, live);
    if (!prepared) return this.syncLocked(id, live);
    const head = prepared.snapshot;
    // A peer can initialize (or membership can change) between sync and prepare.
    // Never create tentative MLS state from a stale initialization snapshot.
    if (head.initialized || !head.ready || head.status !== 'uninitialized' || head.group_id !== expected.group_id ||
        head.cursor !== expected.cursor || head.epoch !== expected.epoch || head.roster_version !== expected.roster_version ||
        !samePins(pinsOf(head.desired), pinsOf(expected.desired))) return this.syncLocked(id, live);
    const pins = await this.pin(head.desired, live);
    const ownRecord = await this.readRecord(live.account, live);
    const ownPrepared = prepared.packages.find(p => p.device_id === live.device.deviceId);
    const own = ownRecord.value.packages.find(p => p.id === ownPrepared?.package_id);
    if (!own) throw new Error('Private initialization key package is missing');
    const state = await mls.create(head.group_id, own, [live.device]);
    live();
    const proposals = [];
    for (const p of prepared.packages) {
      if (p.device_id === live.device.deviceId) continue;
      proposals.push({ proposalType: 'add', add: { keyPackage: await mls.validatePackage(fromBase64(p.bytes), pins) } });
      live();
    }
    const added = await mls.commit(state, proposals, pins);
    const request = {
      device_id: live.device.deviceId, operation_id: operation, expected_cursor: head.cursor,
      expected_epoch: head.epoch, roster_version: head.roster_version, kind: 'init',
      bytes: toBase64(added.bytes), roster: wireRoster(added.state),
      welcome: added.welcome ? toBase64(added.welcome) : null, packages: prepared.packages.map(p => p.package_id)
    };
    const value = { state: null, pins: [], cursor: head.cursor, epoch: 0, applied_version: 0, messages: [], burns: 0,
      outbox: { request, nextState: mls.storeState(added.state), pins } };
    const record = await this.save(id, existing, value, live);
    await this.resolve(id, record, live);
    return this.syncLocked(id, live);
  }

  async reconcile(id) {
    return this.withGroup(id, live => this.reconcileLocked(id, live));
  }

  async reconcileLocked(id, live, synced) {
    synced ??= await this.syncLocked(id, live);
    if (synced.status !== 'membership') return synced;
    const head = synced.head, record = await this.readRecord(id, live);
    const operation = crypto.randomUUID();
    const prepared = await this.prepareLocked(id, operation, live);
    if (!prepared) return this.syncLocked(id, live);
    const current = prepared.snapshot;
    if (current.group_id !== head.group_id || current.cursor !== head.cursor || current.epoch !== head.epoch ||
        current.roster_version !== head.roster_version || !samePins(pinsOf(current.desired), pinsOf(head.desired))) {
      return this.syncLocked(id, live);
    }
    const state = await mls.restoreState(record.value.state, record.value.pins, head.group_id);
    live();
    const pins = await this.pin(current.desired, live);
    const proposals = mls.roster(state).filter(p => !pins.some(k => k.deviceId === p.deviceId)).map(p => ({ proposalType: 'remove', remove: { removed: p.leafIndex } }));
    if (pins.some(p => !mls.roster(state).some(k => k.deviceId === p.deviceId))) throw new Error('Adding new group members is not supported yet');
    const changed = await mls.commit(state, proposals, pins);
    record.value.outbox = {
      nextState: mls.storeState(changed.state), pins,
      request: { device_id: live.device.deviceId, operation_id: operation, expected_cursor: head.cursor,
        expected_epoch: head.epoch, roster_version: head.roster_version, kind: 'commit', bytes: toBase64(changed.bytes), roster: wireRoster(changed.state), welcome: null, packages: [] }
    };
    const saved = await this.save(id, record, record.value, live);
    await this.resolve(id, saved, live);
    return this.syncLocked(id, live);
  }

  async send(id, text) {
    return this.withGroup(id, async live => {
      for (let attempt = 0; attempt < SEND_ATTEMPTS; attempt++) {
        const synced = await this.ensureReadyLocked(id, live);
        if (synced.status !== 'ready') throw Object.assign(new Error('Conversation encryption is not ready'), { code: 'NOT_READY', result: synced });
        const record = await this.readRecord(id, live), head = synced.head;
        if (record.value.burns >= 32) throw new Error('Too many rejected sends; messaging paused');
        const state = await mls.restoreState(record.value.state, record.value.pins, head.group_id);
        live();
        const operation = crypto.randomUUID(), sent = await mls.encrypt(state, text, operation);
        live();
        record.value.state = mls.storeState(sent.state);
        record.value.messages.push({ id: operation, text, account_id: live.account, device_id: live.device.deviceId, created_at: null, status: 'pending' });
        record.value.outbox = { request: {
          device_id: live.device.deviceId, operation_id: operation, expected_cursor: head.cursor, expected_epoch: head.epoch,
          roster_version: head.roster_version, kind: 'application', bytes: toBase64(sent.bytes), roster: wireRoster(sent.state), welcome: null, packages: []
        } };
        live();
        const saved = await this.save(id, record, record.value, live);
        const result = await this.resolve(id, saved, live);
        if (result.accepted) return this.syncLocked(id, live);
        // resolve returns false only after 409 + a definitive missing receipt.
        // It durably burns this generation; the next attempt uses fresh bytes/ID.
      }
      const result = await this.ensureReadyLocked(id, live);
      throw Object.assign(new Error('Conversation changed. Your message was not sent; try again'), { code: 'SEND_REJECTED', result });
    });
  }

  async fingerprints(id) {
    return this.withGroup(id, async live => {
      const record = await this.readRecord(id, live);
      if (!record) return [];
      const result = await Promise.all(record.value.pins.map(async pin => {
        const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', pin.signatureKey));
        live();
        return { accountId: pin.accountId, deviceId: pin.deviceId, fingerprint: Array.from(hash, b => b.toString(16).padStart(2, '0')).join('').match(/.{1,8}/g).join(' ') };
      }));
      live();
      return result;
    });
  }
}
