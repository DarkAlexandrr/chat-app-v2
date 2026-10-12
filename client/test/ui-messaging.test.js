import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

// Exercise the shipped UI orchestration without WASM, browser dependencies or
// enabling messaging on a server. Coordinator results are deliberate fixtures.
const source = fs.readFileSync(new URL('../../web/app.js', import.meta.url), 'utf8');
const section = source.slice(source.indexOf('// ---------- Encrypted messaging ----------'), source.indexOf('// ---------- Members ----------'));
function harness(client) {
  const nodes = new Map();
  const makeNode = () => ({ value: '', hidden: false, disabled: false, open: false,
    textContent: '', children: [], append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; }, addEventListener() {},
    reset() {}, close() { this.open = false; }, showModal() { this.open = true; }, focus() {} });
  const $ = id => { if (!nodes.has(id)) nodes.set(id, makeNode()); return nodes.get(id); };
  const context = vm.createContext({ $, state: { generation: 1, selected: 'chat', view: 'chat', user: { id: 'me', username: 'Me' }, friends: { friends: [] } },
    selectedConversation: () => ({ id: 'chat', status: 'ok', peer_id: 'peer', peer: 'Peer' }),
    t: key => key, title: () => 'Peer', element: () => makeNode(), lang: 'en',
    setInterval() {}, document: { hidden: false }, fail: error => { throw error; } });
  vm.runInContext(section + '\nglobalThis.ui = { messaging, runMessaging, clearConversationMessages, lockMessaging, canSend };', context);
  context.ui.messaging.client = client;
  context.ui.messaging.enabled = true;
  context.ui.messaging.result = { status: 'ready', messages: [] };
  return { ...context.ui, $ };
}
const sent = (id, text, account_id = 'me') => ({ id, text, account_id, status: 'sent' });
function lostAck(sync) {
  return { unlocked: true, send: async () => { throw new Error('Lost acknowledgement'); }, sync, lock() { this.unlocked = false; } };
}

test('retry confirmation clears the unchanged failed-send draft', async () => {
  const ui = harness(lostAck(async () => ({ status: 'ready', messages: [sent('accepted', 'hello')] })));
  ui.$('composer-input').value = 'hello';
  await ui.runMessaging('send', 'hello');
  assert.equal(ui.$('composer-input').value, 'hello');
  assert.equal(ui.canSend(), false);
  await ui.runMessaging('sync');
  assert.equal(ui.$('composer-input').value, '');
  assert.equal(ui.$('send-message').disabled, true);
  assert.equal(ui.messaging.failedSend, null);
});

test('definitively absent send retains the draft for a deliberate retry', async () => {
  const ui = harness(lostAck(async () => ({ status: 'ready', messages: [] })));
  ui.$('composer-input').value = 'hello';
  await ui.runMessaging('send', 'hello');
  await ui.runMessaging('sync');
  assert.equal(ui.$('composer-input').value, 'hello');
  assert.equal(ui.canSend(), true);
});

test('an old identical message or another sender does not confirm the failed send', async () => {
  const ui = harness(lostAck(async () => ({ status: 'ready', messages: [sent('old', 'hello'), sent('incoming', 'hello', 'peer')] })));
  ui.messaging.result.messages = [sent('old', 'hello')];
  ui.$('composer-input').value = 'hello';
  await ui.runMessaging('send', 'hello');
  await ui.runMessaging('sync');
  assert.equal(ui.$('composer-input').value, 'hello');
});

test('confirmation does not erase a changed draft', async () => {
  const ui = harness(lostAck(async () => ({ status: 'ready', messages: [sent('accepted', 'hello')] })));
  ui.$('composer-input').value = 'hello';
  await ui.runMessaging('send', 'hello');
  ui.$('composer-input').value = 'new draft';
  await ui.runMessaging('sync');
  assert.equal(ui.$('composer-input').value, 'new draft');
});

test('conversation change discards stale send completion and its draft evidence', async () => {
  let finish;
  const ui = harness({ unlocked: true, send: () => new Promise(resolve => { finish = resolve; }) });
  ui.$('composer-input').value = 'hello';
  const sending = ui.runMessaging('send', 'hello');
  ui.clearConversationMessages();
  ui.$('composer-input').value = 'other conversation';
  finish({ status: 'ready', messages: [sent('accepted', 'hello')] });
  await sending;
  assert.equal(ui.$('composer-input').value, 'other conversation');
  assert.equal(ui.messaging.result, null);
  assert.equal(ui.messaging.failedSend, null);
});

test('lock discards stale sync completion and keeps sending disabled', async () => {
  let finish;
  const ui = harness({ unlocked: true, sync: () => new Promise(resolve => { finish = resolve; }), lock() { this.unlocked = false; } });
  const syncing = ui.runMessaging('sync');
  ui.lockMessaging();
  finish({ status: 'ready', messages: [sent('accepted', 'hello')] });
  await syncing;
  assert.equal(ui.canSend(), false);
  assert.equal(ui.messaging.result, null);
  assert.equal(ui.$('message-list').children.length, 0);
});

test('chat markup and renderer contain no manual messaging lock/unlock controls', () => {
  const html = fs.readFileSync(new URL('../../web/index.html', import.meta.url), 'utf8');
  assert.doesNotMatch(html, /id="(?:messaging-unlock|vault-toggle|vault-state)"/);
  assert.doesNotMatch(source, /\$\('(?:messaging-unlock|vault-toggle|vault-state)'\)/);
});

test('sync automatically initializes and reconciles instead of asking for an unlock', async () => {
  for (const status of ['initializing', 'membership']) {
    let called = 0;
    const method = status === 'initializing' ? 'initialize' : 'reconcile';
    const client = { unlocked: true, sync: async () => ({ status, messages: [] }),
      [method]: async () => { called++; return { status: 'ready', messages: [] }; } };
    const ui = harness(client);
    await ui.runMessaging('sync');
    assert.equal(called, 1);
    assert.equal(ui.canSend(), true);
  }
});
