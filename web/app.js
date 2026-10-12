'use strict';
const $ = id => document.getElementById(id);
const noFriends = () => ({ friends: [], incoming: [], outgoing: [], blocked: [] });
const state = { user: null, conversations: [], friends: noFriends(), selected: null, view: 'chats', friendsTab: 'all', registration: false, socket: null, reconnect: null, refreshTimer: null, generation: 0, retry: 1000, online: false };

// ---------- Feedback ----------
let toastTimer;
function toast(message) { $('toast').textContent = message; $('toast').hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => { $('toast').hidden = true; }, 4000); }
function showError(message) { $('error-message').textContent = message; if (!$('error-dialog').open) $('error-dialog').showModal(); }
function fail(error) { if (error.status === 401) signedOut(); else showError(error.message); }
/** Styled replacement for confirm(). Resolves true when the user confirms. */
function confirmDialog({ title, text, action }) {
  const dialog = $('confirm-dialog');
  $('confirm-title').textContent = title; $('confirm-text').textContent = text; $('confirm-ok').textContent = action;
  return new Promise(resolve => {
    const finish = value => { dialog.onclose = null; dialog.close(); resolve(value); };
    $('confirm-ok').onclick = () => finish(true); $('confirm-cancel').onclick = () => finish(false);
    dialog.onclose = () => resolve(false);
    dialog.showModal(); $('confirm-cancel').focus();
  });
}

// ---------- API ----------
async function api(path, body) {
  let response;
  try {
    response = await fetch(`/api/${path}`, { method: body === undefined ? 'GET' : 'POST', credentials: 'same-origin', headers: body === undefined ? {} : { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(15000) });
  } catch (error) {
    throw new Error(t(error.name === 'TimeoutError' ? 'error.timeout' : 'error.network'));
  }
  if (!response.ok) {
    let detail = {};
    try { detail = await response.json(); } catch {}
    let message;
    if (typeof detail.message === 'string' && detail.message) message = serverText(detail.message);
    else {
      const keys = { 400: path === 'register' ? 'error.badRegister' : 'error.badRequest', 401: path === 'login' ? 'error.badLogin' : 'error.expired', 403: detail.reason === 'origin' ? 'error.origin' : 'error.forbidden', 404: 'error.notFound', 409: 'error.taken', 429: 'error.tooMany', 503: 'error.busy' };
      message = t(keys[response.status] || 'error.generic', { origin: location.origin, status: response.status });
    }
    const error = new Error(message); error.status = response.status; throw error;
  }
  if (response.status === 204) return null;
  try { return await response.json(); } catch { throw new Error(t('error.response')); }
}

// ---------- DOM helpers ----------
function element(tag, className, text) { const el = document.createElement(tag); if (className) el.className = className; if (text !== undefined) el.textContent = text; return el; }
function icon(name) { const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); svg.setAttribute('class', 'icon'); const use = document.createElementNS('http://www.w3.org/2000/svg', 'use'); use.setAttribute('href', `#i-${name}`); svg.append(use); return svg; }
function initials(name) { const parts = name.trim().split(/[\s_]+/).filter(Boolean); return ((parts[0]?.[0] || '?') + (parts[1]?.[0] || parts[0]?.[1] || '')).toUpperCase(); }
function hue(name) { let h = 0; for (const ch of name) h = (h * 31 + ch.codePointAt(0)) >>> 0; return [235, 200, 160, 140, 28, 340, 280, 10][h % 8]; }
/** Fills an .avatar element with initials and a colour derived from the name. */
function paint(el, name, group = false) { el.textContent = initials(name); el.style.setProperty('--hue', hue(name)); el.classList.toggle('group', group); return el; }
function avatarFor(name, group = false, className = '') { return paint(element('span', `avatar ${className}`.trim()), name, group); }
function button(label, className, handler) { const b = element('button', className, label); b.type = 'button'; b.onclick = handler; return b; }
function roundButton(iconName, label, className, handler) {
  const b = element('button', `round ${className}`); b.type = 'button'; b.setAttribute('aria-label', label); b.title = label; b.append(icon(iconName));
  b.onclick = async () => { b.disabled = true; try { await handler(); } finally { b.disabled = false; } };
  return b;
}

// ---------- Session ----------
function disconnect() { clearTimeout(state.reconnect); clearTimeout(state.refreshTimer); state.reconnect = null; state.refreshTimer = null; if (state.socket) { state.socket.onclose = null; state.socket.close(); state.socket = null; } }
function signedOut() {
  disconnect(); state.generation++; state.user = null; state.conversations = []; state.friends = noFriends(); state.selected = null; state.view = 'chats';
  $('auth').hidden = false; $('workspace').hidden = true;
  for (const id of ['conversation-list', 'friend-sections', 'session-list', 'member-list']) $(id).replaceChildren();
  document.querySelectorAll('dialog[open]').forEach(dialog => dialog.close());
}
async function refreshSession() {
  let user;
  try { user = await api('me'); }
  catch (error) { if (error.status === 401) signedOut(); else showError(error.message); return; }
  await showWorkspace(user);
}
async function showWorkspace(user) {
  state.user = user; $('auth').hidden = true; $('workspace').hidden = false;
  $('self-name').textContent = user.username; paint($('self-avatar'), user.username); $('self-avatar').append(element('span', 'presence'));
  renderConnection(); render();
  await refreshConversations(); connect();
}
function renderConnection() {
  $('connection').textContent = t(state.online ? 'side.online' : 'side.reconnecting');
  $('self-avatar').classList.toggle('online', state.online);
}

// ---------- Conversations ----------
function title(c) { return c.direct && c.peer ? c.peer : c.title; }
function subtitle(c) {
  if (c.direct) return c.status === 'ok' ? t('chat.direct') : t(c.status === 'not_friends' ? 'chat.notFriendsLabel' : 'chat.blockedLabel');
  return t('chat.members', { n: c.member_count });
}
function conversationItem(c) {
  const item = element('button', `conversation-item${state.selected === c.id ? ' active' : ''}`); item.type = 'button';
  if (state.selected === c.id) item.setAttribute('aria-current', 'true');
  const meta = element('span', 'meta'); meta.append(element('strong', '', title(c)), element('small', c.status === 'ok' ? '' : 'flag', subtitle(c)));
  item.append(avatarFor(title(c), !c.direct), meta);
  item.onclick = () => openConversation(c.id);
  return item;
}
function renderConversations() {
  const list = $('conversation-list'); list.replaceChildren();
  const q = $('conversation-filter').value.trim().toLowerCase();
  const visible = state.conversations.filter(c => title(c).toLowerCase().includes(q));
  const direct = visible.filter(c => c.direct), groups = visible.filter(c => !c.direct);
  const heading = (key, action) => { const h = element('div', 'list-heading'); h.append(element('span', '', t(key))); if (action) h.append(action); return h; };
  const add = element('button'); add.type = 'button'; add.setAttribute('aria-label', t('side.newGroup')); add.title = t('side.newGroup'); add.append(icon('plus')); add.onclick = openNewGroup;
  list.append(heading('side.direct'));
  if (direct.length) direct.forEach(c => list.append(conversationItem(c)));
  else list.append(element('p', 'list-empty', t(q ? 'side.noMatch' : 'side.emptyDirect')));
  list.append(heading('side.groups', add));
  if (groups.length) groups.forEach(c => list.append(conversationItem(c)));
  else list.append(element('p', 'list-empty', t(q ? 'side.noMatch' : 'side.emptyGroups')));
}
async function refreshConversations() {
  const generation = state.generation;
  try {
    const conversations = await api('conversations');
    if (!state.user || generation !== state.generation) return;
    state.conversations = conversations;
    if (state.selected && !conversations.some(c => c.id === state.selected)) { state.selected = null; if (state.view === 'chat') state.view = 'chats'; }
    render();
    if (state.selected && !$('member-panel').hidden) await loadMembers();
    await refreshFriends();
  } catch (error) { fail(error); }
}

// ---------- Views ----------
const blockedCopy = {
  blocked_by_me: ['block.meTitle', 'block.meText', 'block.meAction'],
  blocked_by_them: ['block.themTitle', 'block.themText', null],
  not_friends: ['block.friendTitle', 'block.friendText', 'block.friendAction'],
};
function selectedConversation() { return state.conversations.find(c => c.id === state.selected); }
function openConversation(id) { state.selected = id; state.view = 'chat'; closeMembers(); render(); }
function goHome() { state.selected = null; state.view = 'chats'; closeMembers(); render(); }
function showFriends(tab) { state.selected = null; state.view = 'friends'; if (tab) state.friendsTab = tab; closeMembers(); render(); refreshFriends(); if (state.friendsTab === 'add') $('friend-username').focus(); }
function render() {
  $('workspace').dataset.view = state.view;
  const friends = state.view === 'friends';
  $('home-button').classList.toggle('active', !friends); $('friends-button').classList.toggle('active', friends);
  for (const item of document.querySelectorAll('.tabbar-item')) item.classList.toggle('active', item.dataset.nav === (friends ? 'friends' : 'chats'));
  renderConversations(); renderSelected(); renderFriends();
}
function setHeaderIcon(name) { $('header-icon').querySelector('use').setAttribute('href', `#i-${name}`); }
function renderSelected() {
  const friends = state.view === 'friends';
  const c = friends ? null : selectedConversation();
  const copy = c && c.status !== 'ok' ? blockedCopy[c.status] : null;
  const name = c ? title(c) : '';
  $('friends-view').hidden = !friends;
  $('empty-state').hidden = friends || !!c;
  $('conversation-state').hidden = !c || !!copy;
  $('chat-alert').hidden = !copy;
  $('composer').hidden = !c || !!copy;
  if (copy) {
    $('chat-alert-title').textContent = t(copy[0], { name }); $('chat-alert-text').textContent = t(copy[1], { name });
    $('chat-alert-action').hidden = !copy[2]; $('chat-alert-action').textContent = copy[2] ? t(copy[2]) : '';
  }
  if (c && !copy) {
    paint($('start-avatar'), name, !c.direct);
    $('selected-title').textContent = name;
    $('start-text').textContent = t(c.direct ? 'chat.startTitle' : 'chat.startGroup', { name });
    $('composer-input').placeholder = t('chat.composerOff');
  }
  $('header-avatar').hidden = !c; $('header-icon').hidden = !!c;
  if (c) paint($('header-avatar'), name, !c.direct); else setHeaderIcon(friends ? 'friends' : 'chat');
  $('conversation-title').textContent = c ? name : t(friends ? 'friends.title' : 'nav.chats');
  $('conversation-subtitle').textContent = c ? (copy ? t('chat.unavailable') : subtitle(c)) : '';
  $('members-button').hidden = !c || c.direct;
  $('leave-button').hidden = !c || c.direct;
  $('block-button').hidden = !c || !c.direct || c.status === 'blocked_by_me';
}

// ---------- Members ----------
const narrow = window.matchMedia('(max-width: 1099px)');
function closeMembers() { $('member-panel').hidden = true; $('scrim').hidden = true; }
async function toggleMembers() {
  if (!$('member-panel').hidden) { closeMembers(); return; }
  $('member-panel').hidden = false; $('scrim').hidden = !narrow.matches;
  await loadMembers();
}
async function loadMembers() {
  const selected = state.selected, generation = state.generation;
  if (!selected) return;
  try {
    const members = await api(`conversations/${selected}/members`);
    if (state.selected !== selected || generation !== state.generation || !state.user) return;
    const list = $('member-list'); list.replaceChildren();
    for (const member of members) {
      const row = element('div', 'member-row'); const meta = element('div', 'meta');
      meta.append(element('strong', '', member.username), element('small', '', t(member.id === state.user.id ? 'members.you' : 'members.member')));
      row.append(avatarFor(member.username), meta); list.append(row);
    }
  } catch (error) { fail(error); }
}

// ---------- Friends ----------
async function friendAction(path, toastKey, name) {
  try { await api(path, {}); if (toastKey) toast(t(toastKey, { name })); await refreshConversations(); }
  catch (error) { fail(error); }
}
async function blockPerson(person) {
  if (!await confirmDialog({ title: t('confirm.blockTitle', { name: person.username }), text: t('confirm.blockText'), action: t('chat.block') })) return;
  await friendAction(`friends/${person.id}/block`, 'toast.blocked', person.username);
}
async function removeFriend(person) {
  if (!await confirmDialog({ title: t('confirm.removeTitle', { name: person.username }), text: t('confirm.removeText'), action: t('friends.remove') })) return;
  await friendAction(`friends/${person.id}/remove`, 'toast.removed', person.username);
}
async function sendRequest(username) {
  try {
    const result = await api('friends/requests', { username });
    toast(t(result && result.accepted ? 'toast.autoAccepted' : 'toast.sent', { name: username }));
    await refreshConversations(); return true;
  } catch (error) { fail(error); return false; }
}
function personRow(person, label, actions) {
  const row = element('div', 'person'); const meta = element('div', 'meta');
  meta.append(element('strong', '', person.username), element('small', '', label));
  const buttons = element('div', 'person-actions'); buttons.append(...actions);
  row.append(avatarFor(person.username), meta, buttons); return row;
}
function renderFriends() {
  const f = state.friends;
  const count = f.incoming.length;
  for (const badge of document.querySelectorAll('[data-friend-badge]')) { badge.hidden = !count; badge.textContent = count > 9 ? '9+' : String(count); }
  for (const tab of document.querySelectorAll('.friends-tabs .tab')) { const active = tab.dataset.tab === state.friendsTab; tab.classList.toggle('active', active); tab.setAttribute('aria-selected', String(active)); }
  $('friend-form').hidden = state.friendsTab !== 'add';
  const root = $('friend-sections'); root.replaceChildren();
  const blockedIds = new Set(f.blocked.map(p => p.id));
  const friends = f.friends.filter(p => !blockedIds.has(p.id));
  let rows = [], countKey, emptyKey;
  if (state.friendsTab === 'all' || state.friendsTab === 'add') {
    if (state.friendsTab === 'add' && !friends.length) return;
    countKey = 'friends.countAll'; emptyKey = 'friends.emptyAll';
    rows = friends.map(p => personRow(p, t('friends.friend'), [
      roundButton('chat', t('friends.message'), '', async () => { if (p.conversation_id) openConversation(p.conversation_id); }),
      roundButton('close', t('friends.remove'), 'bad', () => removeFriend(p)),
      roundButton('block', t('chat.block'), 'bad', () => blockPerson(p)),
    ]));
  } else if (state.friendsTab === 'pending') {
    countKey = 'friends.countPending'; emptyKey = 'friends.emptyPending';
    rows = [
      ...f.incoming.map(p => personRow(p, t('friends.incoming'), [
        roundButton('check', t('friends.accept'), 'ok', () => friendAction(`friends/${p.id}/accept`, 'toast.accepted', p.username)),
        roundButton('close', t('friends.decline'), 'bad', () => friendAction(`friends/${p.id}/remove`, 'toast.declined')),
        roundButton('block', t('chat.block'), 'bad', () => blockPerson(p)),
      ])),
      ...f.outgoing.map(p => personRow(p, t('friends.outgoing'), [
        roundButton('close', t('friends.cancel'), 'bad', () => friendAction(`friends/${p.id}/remove`, 'toast.cancelled')),
      ])),
    ];
  } else {
    countKey = 'friends.countBlocked'; emptyKey = 'friends.emptyBlocked';
    rows = f.blocked.map(p => personRow(p, t('friends.isBlocked'), [
      button(t('friends.unblock'), 'button secondary', () => friendAction(`friends/${p.id}/unblock`, 'toast.unblocked', p.username)),
    ]));
  }
  if (!rows.length) { root.append(element('p', 'friends-empty', t(emptyKey))); return; }
  root.append(element('div', 'friends-count', t(countKey, { n: rows.length })), ...rows);
}
async function refreshFriends() {
  const generation = state.generation;
  try {
    const friends = await api('friends');
    if (!state.user || generation !== state.generation) return;
    state.friends = friends; renderFriends();
  } catch (error) { fail(error); }
}

// ---------- Groups ----------
function openNewGroup() {
  const list = $('group-friends'); list.replaceChildren();
  const blockedIds = new Set(state.friends.blocked.map(p => p.id));
  const friends = state.friends.friends.filter(p => !blockedIds.has(p.id));
  if (!friends.length) list.append(element('p', 'pick-empty', t('group.noFriends')));
  for (const friend of friends) {
    const row = element('label', 'pick'); const box = element('input'); box.type = 'checkbox'; box.name = 'member'; box.value = friend.username;
    row.append(avatarFor(friend.username, false, 'small'), element('span', 'name', friend.username), box); list.append(row);
  }
  $('conversation-form').reset(); $('new-dialog').showModal();
}

// ---------- Realtime ----------
function setOnline(value) { state.online = value; renderConnection(); }
function connect() {
  if (!state.user || state.socket || state.reconnect) return;
  const generation = state.generation;
  const socket = new WebSocket(`${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/api/events`); state.socket = socket;
  socket.onopen = () => { state.retry = 1000; setOnline(true); refreshConversations(); };
  socket.onmessage = event => {
    if (event.data !== 'refresh' || state.refreshTimer) return;
    state.refreshTimer = setTimeout(() => { state.refreshTimer = null; refreshConversations(); }, 200);
  };
  socket.onerror = () => socket.close();
  socket.onclose = () => {
    if (state.socket !== socket) return;
    state.socket = null; setOnline(false);
    if (!state.user || generation !== state.generation) return;
    state.reconnect = setTimeout(async () => { state.reconnect = null; await refreshSession(); }, state.retry + Math.random() * 500);
    state.retry = Math.min(state.retry * 2, 30000);
  };
}

// ---------- Auth ----------
function authMode(registration) {
  state.registration = registration;
  const form = $('auth-form');
  $('confirm-field').hidden = !registration; form.elements.confirmation.required = registration;
  form.elements.password.autocomplete = registration ? 'new-password' : 'current-password';
  $('auth-heading').textContent = t(registration ? 'auth.titleRegister' : 'auth.title');
  $('auth-description').textContent = t(registration ? 'auth.subtitleRegister' : 'auth.subtitle');
  $('submit').textContent = t(registration ? 'auth.signUp' : 'auth.signIn');
  $('admin-help').hidden = registration;
  for (const [id, active] of [['login-tab', !registration], ['register-tab', registration]]) { $(id).classList.toggle('active', active); $(id).setAttribute('aria-selected', String(active)); }
  $('auth-status').textContent = ''; form.elements.confirmation.value = '';
  $('password').type = 'password'; $('show-password').textContent = t('auth.show'); $('show-password').setAttribute('aria-pressed', 'false');
}
$('show-password').onclick = () => {
  const visible = $('password').type === 'password'; $('password').type = visible ? 'text' : 'password';
  $('show-password').textContent = t(visible ? 'auth.hide' : 'auth.show'); $('show-password').setAttribute('aria-pressed', String(visible));
};
$('login-tab').onclick = () => authMode(false); $('register-tab').onclick = () => authMode(true);
$('auth-form').onsubmit = async event => {
  event.preventDefault(); const submit = $('submit'); if (submit.disabled) return;
  const fields = event.target.elements;
  const username = fields.username.value.trim().toLowerCase(); const password = fields.password.value;
  const bytes = new TextEncoder().encode(password).length;
  let validation = '';
  if (!/^[a-z0-9_]{3,32}$/.test(username)) validation = t('error.username');
  else if (bytes < 12 || bytes > 128) validation = t('error.password');
  else if (state.registration && password !== fields.confirmation.value) validation = t('error.mismatch');
  if (validation) { $('auth-status').textContent = validation; return; }
  submit.disabled = true; submit.textContent = t(state.registration ? 'auth.creating' : 'auth.signingIn');
  event.target.setAttribute('aria-busy', 'true'); $('auth-status').textContent = '';
  try {
    await api(state.registration ? 'register' : 'login', { username, password });
    event.target.reset();
    // The server set an HttpOnly cookie; confirm the browser actually sends it back.
    let user;
    try { user = await api('me'); }
    catch (error) { throw new Error(error.status === 401 ? t('error.cookie') : error.message); }
    state.generation++; await showWorkspace(user);
  }
  catch (error) { $('auth-status').textContent = error.message; showError(error.message); }
  finally { fields.password.value = ''; fields.confirmation.value = ''; submit.disabled = false; submit.textContent = t(state.registration ? 'auth.signUp' : 'auth.signIn'); event.target.setAttribute('aria-busy', 'false'); }
};

// ---------- Settings ----------
async function loadSessions() {
  const generation = state.generation;
  const sessions = await api('sessions');
  if (generation !== state.generation) return;
  const list = $('session-list'); list.replaceChildren();
  for (const session of sessions) {
    const row = element('div', 'session-row'); const meta = element('div');
    meta.append(element('strong', '', t('settings.session', { id: session.id.slice(0, 8) })), element('small', '', t('settings.created', { date: new Date(session.created_at).toLocaleString(lang) })), element('small', '', t('settings.expires', { date: new Date(session.expires_at).toLocaleString(lang) })));
    const revoke = button(t('settings.revoke'), 'button danger-ghost', async () => {
      if (!await confirmDialog({ title: t('confirm.revokeTitle'), text: t('confirm.revokeText'), action: t('settings.revoke') })) return;
      revoke.disabled = true;
      try { await api(`sessions/${session.id}/revoke`, {}); await api('me'); await loadSessions(); toast(t('toast.revoked')); }
      catch (error) { revoke.disabled = false; fail(error); }
    });
    row.append(meta, revoke); list.append(row);
  }
}
async function openSettings() {
  const user = state.user; if (!user) return;
  paint($('settings-avatar'), user.username); $('settings-name').textContent = user.username;
  $('settings-role').textContent = user.is_admin ? t('settings.admin') : '';
  $('admin-note').hidden = !user.is_admin;
  syncChoices(); $('settings-dialog').showModal();
  try { await loadSessions(); } catch (error) { fail(error); }
}
async function signout(all) {
  if (all && !await confirmDialog({ title: t('confirm.allTitle'), text: t('confirm.allText'), action: t('settings.signOutAll') })) return;
  try { await api(all ? 'sessions/revoke-all' : 'logout', {}); signedOut(); toast(t('toast.signedOut')); }
  catch (error) { fail(error); }
}
let theme = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
try { const saved = localStorage.getItem('private-chat-theme'); if (saved === 'light' || saved === 'dark') theme = saved; } catch {}
function applyTheme() { document.documentElement.dataset.theme = theme; document.querySelector('meta[name=theme-color]').content = theme === 'dark' ? '#1e1f22' : '#ebedef'; }
function syncChoices() {
  for (const b of document.querySelectorAll('[data-theme-choice]')) b.classList.toggle('active', b.dataset.themeChoice === theme);
  for (const b of document.querySelectorAll('[data-lang]')) b.classList.toggle('active', b.dataset.lang === lang);
}

// ---------- Wiring ----------
document.querySelectorAll('[data-close]').forEach(b => { b.onclick = () => b.closest('dialog').close(); });
$('home-button').onclick = goHome;
$('friends-button').onclick = () => showFriends();
$('settings-button').onclick = $('user-settings').onclick = openSettings;
for (const item of document.querySelectorAll('.tabbar-item')) {
  item.onclick = () => { if (item.dataset.nav === 'settings') openSettings(); else if (item.dataset.nav === 'friends') showFriends(); else goHome(); };
}
for (const tab of document.querySelectorAll('.friends-tabs .tab')) tab.onclick = () => showFriends(tab.dataset.tab);
$('empty-add-friend').onclick = () => showFriends('add');
$('back-button').onclick = goHome;
$('new-conversation').onclick = openNewGroup;
$('conversation-filter').oninput = renderConversations;
$('members-button').onclick = toggleMembers;
$('close-members').onclick = closeMembers; $('scrim').onclick = closeMembers;
$('friend-form').onsubmit = async event => {
  event.preventDefault(); const submit = event.target.querySelector('[type=submit]'); if (submit.disabled) return;
  const username = $('friend-username').value.trim().toLowerCase();
  if (!/^[a-z0-9_]{3,32}$/.test(username)) { showError(t('error.username')); return; }
  submit.disabled = true;
  try { if (await sendRequest(username)) $('friend-username').value = ''; } finally { submit.disabled = false; }
};
$('conversation-form').onsubmit = async event => {
  event.preventDefault(); const submit = event.target.querySelector('[type=submit]'); if (submit.disabled) return;
  const name = event.target.elements.title.value.trim();
  const usernames = [...event.target.querySelectorAll('input[name=member]:checked')].map(box => box.value);
  if (!name) { showError(t('error.groupName')); return; }
  if (!usernames.length) { showError(t('error.pickFriend')); return; }
  submit.disabled = true;
  try {
    const conversation = await api('conversations', { title: name, usernames });
    $('new-dialog').close(); await refreshConversations(); openConversation(conversation.id); toast(t('toast.groupCreated'));
  } catch (error) { fail(error); }
  finally { submit.disabled = false; }
};
$('block-button').onclick = async () => { const c = selectedConversation(); if (c && c.direct) await blockPerson({ id: c.peer_id, username: c.peer }); };
$('leave-button').onclick = async () => {
  const c = selectedConversation(); if (!c) return;
  if (!await confirmDialog({ title: t('confirm.leaveTitle', { name: c.title }), text: t('confirm.leaveText'), action: t('chat.leave') })) return;
  try { await api(`conversations/${c.id}/leave`, {}); goHome(); await refreshConversations(); toast(t('toast.left')); }
  catch (error) { fail(error); }
};
$('chat-alert-action').onclick = async () => {
  const c = selectedConversation(); if (!c) return;
  if (c.status === 'blocked_by_me') await friendAction(`friends/${c.peer_id}/unblock`, 'toast.unblocked', c.peer);
  else if (c.status === 'not_friends') await sendRequest(c.peer);
};
$('logout').onclick = () => signout(false); $('revoke-all').onclick = () => signout(true);
for (const b of document.querySelectorAll('[data-theme-choice]')) b.onclick = () => { theme = b.dataset.themeChoice; applyTheme(); syncChoices(); try { localStorage.setItem('private-chat-theme', theme); } catch {} };
for (const b of document.querySelectorAll('[data-lang]')) b.onclick = () => {
  setLang(b.dataset.lang); syncChoices(); authMode(state.registration); renderConnection();
  if (state.user) { render(); if ($('settings-dialog').open) openSettings(); }
};
document.addEventListener('keydown', event => { if (event.key === 'Escape' && !$('member-panel').hidden) closeMembers(); });
document.addEventListener('visibilitychange', () => { if (!document.hidden && state.user) refreshSession(); });

applyTheme(); applyStrings(); syncChoices(); authMode(false);
refreshSession();
