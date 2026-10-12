import { runMlsFlow } from './flow.js';
import { Vault } from '../src/vault.js';
import * as adapter from '../src/mls.js';
import { browserMessageFlow } from './browser-message-flow.js';

const assert = {
  equal(actual, expected) {
    if (actual !== expected) throw new Error(`Expected ${expected}, received ${actual}`);
  },
  deepEqual(actual, expected) {
    if (JSON.stringify(actual) !== JSON.stringify(expected)) throw new Error('Values differ');
  },
  async rejects(action, label) {
    try { await action(); } catch { return; }
    throw new Error(label || 'Expected rejection');
  }
};

try {
  await runMlsFlow(assert);
  await browserMessageFlow(assert);
  const account = crypto.randomUUID(), deviceId = crypto.randomUUID(), group = crypto.randomUUID();
  const vault = new Vault();
  await vault.create(account, 'browser-only local passphrase');
  const device = await adapter.generateDevice(account, deviceId);
  const kp = await adapter.generatePackage(device);
  let state = await adapter.create(group, kp, [device]);
  const operation = crypto.randomUUID();
  const sent = await adapter.encrypt(state, 'Durable browser message', operation);
  const revision = await vault.write(group, { state: adapter.storeState(sent.state), cursor: 0, outbox: sent.bytes, message: 'Durable browser message' }, 0);
  await assert.rejects(() => vault.write(group, { invalid: true }, 0), 'stale IndexedDB update must reject');
  vault.lock();
  await assert.rejects(() => vault.read(group), 'locked vault must reject');
  await assert.rejects(() => vault.open(account, 'wrong passphrase'), 'wrong passphrase must reject');
  await vault.open(account, 'browser-only local passphrase');
  const restored = await vault.read(group);
  assert.equal(restored.revision, revision);
  assert.equal(restored.value.message, 'Durable browser message');
  state = await adapter.restoreState(restored.value.state, [device], group);
  assert.equal(state.groupContext.epoch, 0n);
  assert.deepEqual(Array.from(restored.value.outbox), Array.from(sent.bytes));
  await navigator.locks.request(`browser-gate:${group}`, async () => {
    await vault.write(group, { ...restored.value, cursor: 1 }, revision);
  });
  await vault.rememberBrowser();
  vault.lock();
  const automatic = new Vault();
  await automatic.browser(account);
  assert.equal((await automatic.read(group)).value.cursor, 1);
  automatic.lock();
  const freshAccount = crypto.randomUUID(), fresh = new Vault();
  await fresh.browser(freshAccount);
  await fresh.write(group, { text: 'automatic IndexedDB key' }, 0);
  fresh.lock();
  await fresh.browser(freshAccount);
  assert.equal((await fresh.read(group)).value.text, 'automatic IndexedDB key');
  fresh.lock();
  await fetch('/result', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ok: true, browser: navigator.userAgent })
  });
} catch (error) {
  await fetch('/result', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ok: false, error: error.stack || String(error) })
  });
}
