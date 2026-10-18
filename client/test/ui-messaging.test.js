import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

// Exercise the shipped UI orchestration without WASM, browser dependencies or
// enabling messaging on a server. Coordinator results are deliberate fixtures.
const source = fs.readFileSync(new URL('../../web/app.js', import.meta.url), 'utf8');
const section = source.slice(source.indexOf('// ---------- Encrypted messaging ----------'), source.indexOf('// ---------- Members ----------'));
function harness(client) {
  client.ensureReady ??= client.sync;
  const nodes = new Map();
  const makeNode = () => ({ value: '', hidden: false, disabled: false, open: false,
    textContent: '', children: [], append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; }, addEventListener() {},
    reset() {}, close() { this.open = false; }, showModal() { this.open = true; }, focus() {} });
  const $ = id => { if (!nodes.has(id)) nodes.set(id, makeNode()); return nodes.get(id); };
  const timers = [];
  const context = vm.createContext({ $, state: { generation: 1, selected: 'chat', view: 'chat', user: { id: 'me', username: 'Me' }, friends: { friends: [] } },
    selectedConversation: () => ({ id: 'chat', status: 'ok', peer_id: 'peer', peer: 'Peer' }),
    t: key => key, title: () => 'Peer', element: () => makeNode(), lang: 'en',
    setInterval() {}, setTimeout: fn => { timers.push(fn); return timers.length; }, clearTimeout() {},
    document: { hidden: false }, fail: error => { throw error; } });
  vm.runInContext(section + '\nglobalThis.ui = { messaging, runMessaging, clearConversationMessages, lockMessaging, canSend };', context);
  context.ui.messaging.client = client;
  context.ui.messaging.enabled = true;
  context.ui.messaging.result = { status: 'ready', messages: [] };
  return { ...context.ui, $, timers };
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

test('sync uses bounded coordinator readiness instead of one-step UI initialization', async () => {
  let called = 0;
  const ui = harness({ unlocked: true,
    ensureReady: async () => { called++; return { status: 'ready', messages: [] }; },
    sync: async () => { throw new Error('Raw sync must not drive UI readiness'); } });
  await ui.runMessaging('sync');
  assert.equal(called, 1);
  assert.equal(ui.canSend(), true);
});

test('background receive sync keeps typing available but serializes send submission', async () => {
  let finish;
  const ui = harness({ unlocked: true, ensureReady: () => new Promise(resolve => { finish = resolve; }) });
  ui.$('composer-input').value = 'draft';
  const syncing = ui.runMessaging('sync');
  assert.equal(ui.$('composer-input').disabled, false);
  assert.equal(ui.$('send-message').disabled, true);
  finish({ status: 'ready', messages: [sent('incoming', 'hello', 'peer')] });
  await syncing;
  assert.equal(ui.$('composer-input').value, 'draft');
  assert.equal(ui.canSend(), true);
});

test('typing during send does not erase the newer draft on acceptance', async () => {
  let finish;
  const ui = harness({ unlocked: true, send: () => new Promise(resolve => { finish = resolve; }) });
  ui.$('composer-input').value = 'hello';
  const sending = ui.runMessaging('send', 'hello');
  ui.$('composer-input').value = 'next message';
  finish({ status: 'ready', messages: [sent('accepted', 'hello')] });
  await sending;
  assert.equal(ui.$('composer-input').value, 'next message');
});

test('definitive rejection preserves verified readiness and unsent draft without another refresh', async () => {
  const result = { status: 'ready', messages: [sent('incoming', 'peer message', 'peer')] };
  const ui = harness({ unlocked: true, send: async () => { throw Object.assign(new Error('Changed'), { code: 'SEND_REJECTED', result }); } });
  ui.$('composer-input').value = 'hello';
  await ui.runMessaging('send', 'hello');
  assert.equal(ui.$('composer-input').value, 'hello');
  assert.equal(ui.canSend(), true);
  assert.equal(ui.messaging.error, 'msg.notSent');
});

test('actual missing keys disable typing and submission after sync', async () => {
  const ui = harness({ unlocked: true, ensureReady: async () => ({ status: 'missing_keys', messages: [] }) });
  await ui.runMessaging('sync');
  assert.equal(ui.$('composer-input').disabled, true);
  assert.equal(ui.canSend(), false);
});

test('transient sync failure keeps verified readiness and retries quietly', async () => {
  let calls = 0;
  const ui = harness({ unlocked: true, ensureReady: async () => {
    if (++calls === 1) throw new TypeError('Failed to fetch');
    return { status: 'ready', messages: [sent('incoming', 'hello', 'peer')] };
  } });
  await ui.runMessaging('sync');
  assert.equal(ui.messaging.result.status, 'ready');
  assert.equal(ui.canSend(), true);
  assert.equal(ui.messaging.reconnecting, true);
  assert.equal(ui.messaging.error, '');
  assert.equal(ui.timers.length, 1);
  await ui.runMessaging('sync');
  assert.equal(ui.messaging.reconnecting, false);
  assert.equal(ui.messaging.result.messages[0].id, 'incoming');
});

test('a coordinator state stays visible and schedules its own retry', async () => {
  let calls = 0;
  const ui = harness({ unlocked: true, ensureReady: async () => ({ status: ++calls === 1 ? 'initializing' : 'ready', messages: [] }) });
  await ui.runMessaging('sync');
  assert.equal(ui.messaging.result.status, 'initializing');
  assert.equal(ui.$('composer-input').disabled, true);
  assert.equal(ui.messaging.reconnecting, false);
  assert.equal(ui.timers.length, 1);
});

test('only the latest 20 messages render and load-earlier reveals the next 20', async () => {
  const messages = Array.from({ length: 45 }, (_, i) => sent(`m${i}`, `message ${i}`));
  const ui = harness({ unlocked: true, ensureReady: async () => ({ status: 'ready', messages }) });
  await ui.runMessaging('sync');
  const list = ui.$('message-list');
  assert.equal(list.children.length, 21);
  assert.equal(list.children[0].children[0].textContent, 'chat.loadEarlier');
  list.children[0].children[0].onclick();
  assert.equal(list.children.length, 41);
  list.children[0].children[0].onclick();
  assert.equal(list.children.length, 45);
});

test('a not-ready send keeps the draft and schedules recovery', async () => {
  const result = { status: 'initializing', messages: [] };
  const ui = harness({ unlocked: true, send: async () => { throw Object.assign(new Error('Not ready'), { code: 'NOT_READY', result }); } });
  ui.$('composer-input').value = 'hello';
  await ui.runMessaging('send', 'hello');
  assert.equal(ui.$('composer-input').value, 'hello');
  assert.equal(ui.messaging.result.status, 'initializing');
  assert.equal(ui.messaging.error, '');
  assert.equal(ui.timers.length, 1);
});
