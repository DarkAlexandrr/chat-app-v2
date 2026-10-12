// End-to-end browser crypto/state flow against a deterministic transport double, not Rust/PostgreSQL.
import { Messaging } from '../src/messaging.js';

export async function browserMessageFlow(assert) {
  const accounts = [crypto.randomUUID(), crypto.randomUUID()];
  const group = crypto.randomUUID();
  const devices = new Map(), packages = new Map(), events = [];
  let roster = [], initialized = false, loseResponse = false, selected;
  const snapshot = () => ({ group_id: group, cursor: events.length, epoch: events.at(-1)?.epoch ?? 0,
    initialized, roster_version: 1, applied_version: initialized ? 1 : 0,
    desired: accounts.map(a => devices.get(a)).filter(Boolean), roster, ready: devices.size === 2,
    status: devices.size !== 2 ? 'missing_devices' : initialized ? 'ok' : 'uninitialized' });
  const api = account => async (path, body) => {
    if (path === 'crypto/device') {
      if (body) { devices.set(account, { account_id: account, ...body }); return body; }
      return devices.get(account) ?? null;
    }
    if (path === 'crypto/packages') {
      if (body) {
        const old = packages.get(account) ?? [];
        for (const p of body.packages) if (!old.some(k => k.id === p.id)) old.push({ ...p, ...devices.get(account), package_id: p.id });
        packages.set(account, old);
        return null;
      }
      return { packages: (packages.get(account) ?? []).filter(p => !p.burned).map(p => ({ id: p.id, expires_at: p.expires_at })) };
    }
    if (path.endsWith('/crypto')) return snapshot();
    if (path.endsWith('/prepare')) {
      selected = new Map(accounts.map(a => [a, packages.get(a).find(p => !p.burned)]));
      for (const p of selected.values()) p.burned = true;
      return { snapshot: snapshot(), packages: Array.from(selected.values()), expires_at: Math.floor(Date.now() / 1000) + 300 };
    }
    if (path.includes('/welcome?')) {
      const event = events[0];
      return { bytes: event.welcome, package_id: selected.get(account).id, cursor: 1, epoch: 1,
        roster_version: 1, roster, created_at: event.created_at };
    }
    if (path.includes('/events?')) return { events: structuredClone(events.filter(e => e.cursor > Number(path.split('=').at(-1)))), head: snapshot() };
    if (path.includes('/operations/')) {
      const e = events.find(e => e.operation_id === path.split('/').at(-1));
      if (!e) throw Object.assign(new Error('Not found'), { status: 404 });
      return structuredClone(e);
    }
    if (path.endsWith('/events')) {
      const old = events.find(e => e.operation_id === body.operation_id);
      if (old) return structuredClone(old);
      if (body.expected_cursor !== events.length) throw Object.assign(new Error('Conflict'), { status: 409 });
      const e = { ...body, cursor: events.length + 1, epoch: body.kind === 'application' ? body.expected_epoch : body.expected_epoch + 1, created_at: new Date().toISOString() };
      events.push(e);
      if (body.kind !== 'application') { initialized = true; roster = body.roster; }
      if (loseResponse) { loseResponse = false; throw new Error('Lost accepted HTTP response'); }
      return structuredClone(e);
    }
    throw new Error(`Unknown browser mock endpoint ${path}`);
  };
  let alice = new Messaging(api(accounts[0]));
  const bob = new Messaging(api(accounts[1]));
  await alice.unlock(accounts[0], 'Alice separate vault passphrase', true);
  await bob.unlock(accounts[1], 'Bob separate vault passphrase', true);
  bob.lock();
  assert.equal((await alice.sync(group)).status, 'initializing');
  assert.equal((await alice.initialize(group)).status, 'ready');
  loseResponse = true;
  await assert.rejects(() => alice.send(group, 'Encrypted offline browser hello'), 'response loss expected');
  alice.lock();
  alice = new Messaging(api(accounts[0]));
  await alice.unlock(accounts[0], 'Alice separate vault passphrase');
  assert.equal((await alice.sync(group)).messages[0].status, 'sent');
  assert.equal(events.length, 2);
  await bob.unlock(accounts[1], 'Bob separate vault passphrase');
  assert.equal((await bob.sync(group)).messages[0].text, 'Encrypted offline browser hello');
  await bob.send(group, 'Browser reply');
  assert.equal((await alice.sync(group)).messages.at(-1).text, 'Browser reply');
  assert.equal((await alice.fingerprints(group)).length, 2);
  alice.lock(); bob.lock();
}
