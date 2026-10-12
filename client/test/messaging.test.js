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
  let loseResponse = false, conflict = false, ownPackage;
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
      preparations.set(body.operation_id, { account, version });
      let selected = [];
      if (!initialized) {
        ownPackage = new Map(desiredAccounts.map(a => [a, packages.get(a).find(p => !p.burned)]));
        for (const p of ownPackage.values()) p.burned = true;
        selected = Array.from(ownPackage.values());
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
      const existing = events.find(e => e.operation_id === body.operation_id);
      if (existing) return structuredClone(existing);
      if (conflict || body.expected_cursor !== events.length) { conflict = false; throw Object.assign(new Error('Conflict'), { status: 409 }); }
      if (body.kind === 'application') assert.deepEqual(body.roster, roster, 'applications carry exact installed roster');
      else {
        assert.deepEqual(preparations.get(body.operation_id), { account, version }, 'commit must own a preparation lease for the same operation ID/version');
        assert.deepEqual(body.roster.map(p => p.account_id).sort(), [...desiredAccounts].sort());
      }
      const event = { ...body, cursor: events.length + 1, epoch: body.kind === 'application' ? body.expected_epoch : body.expected_epoch + 1, created_at: new Date().toISOString() };
      events.push(event);
      if (body.kind !== 'application') { roster = body.roster; initialized = true; }
      if (loseResponse) { loseResponse = false; throw new Error('Network timeout after acceptance'); }
      return structuredClone(event);
    }
    throw new Error(`Unhandled mock route ${path}`);
  };
  return { api, events, remove(account) { desiredAccounts = desiredAccounts.filter(a => a !== account); version++; },
    loseNextResponse() { loseResponse = true; }, rejectNext() { conflict = true; } };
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
  await assert.rejects(() => alice.send(group, 'Rejected'), /not sent/);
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
