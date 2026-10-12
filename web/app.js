'use strict';
const $ = id => document.getElementById(id);
const noFriends = () => ({ friends: [], incoming: [], outgoing: [], blocked: [] });
const state = { user: null, conversations: [], friends: noFriends(), selected: null, registration: false, socket: null, reconnect: null, refreshTimer: null, generation: 0, retry: 1000 };
let toastTimer;
function toast(message) { $('toast').textContent = message; $('toast').hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => { $('toast').hidden = true; }, 6000); }
function showError(message) {
  $('error-message').textContent = message;
  if (!$('error-dialog').open) $('error-dialog').showModal();
}
async function api(path, body) {
  let response;
  try {
    response = await fetch(`/api/${path}`, { method: body === undefined ? 'GET' : 'POST', credentials: 'same-origin', headers: body === undefined ? {} : { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(15000) });
  } catch (error) {
    throw new Error(error.name === 'TimeoutError' ? 'The server took too long to respond. Please try again.' : 'Cannot connect to the server. Check your internet connection and try again.');
  }
  if (!response.ok) {
    let detail = {};
    try { detail = await response.json(); } catch {}
    const forbidden = detail.reason === 'origin' ? `Request rejected: this page's address (${location.origin}) does not match the server's configured PUBLIC_ORIGIN.` : 'You do not have permission to do that.';
    if (typeof detail.message === 'string' && detail.message) { const error = new Error(detail.message); error.status = response.status; throw error; }
    const messages = { 400: path === 'register' ? 'Use a valid username and a password of 12–128 UTF-8 bytes.' : 'Check the conversation name and usernames. All accounts must exist.', 401: path === 'login' ? 'Incorrect username or password. Admin accounts use the same sign-in form.' : 'Your session has expired. Please sign in again.', 403: forbidden, 404: 'Not found or no longer accessible.', 409: 'This username is already taken. Choose another one or sign in.', 429: 'Too many attempts. Wait one minute before trying again.', 503: 'Server is busy. Please try again shortly.' };
    const error = new Error(messages[response.status] || `The server could not complete your request (HTTP ${response.status}). Please try again later.`); error.status = response.status; throw error;
  }
  if (response.status === 204) return null;
  try { return await response.json(); } catch { throw new Error('Unexpected server response. Reload the page; if this continues, check the application deployment.'); }
}
function element(tag, className, text) { const el = document.createElement(tag); if (className) el.className = className; if (text !== undefined) el.textContent = text; return el; }
function avatar(name) { return name.slice(0, 2).toUpperCase(); }
function disconnect() { clearTimeout(state.reconnect); clearTimeout(state.refreshTimer); state.reconnect = null; state.refreshTimer = null; if (state.socket) { state.socket.onclose = null; state.socket.close(); state.socket = null; } }
function signedOut() {
  disconnect(); state.generation++; state.user = null; state.conversations = []; state.friends = noFriends(); state.selected = null;
  $('auth').hidden = false; $('workspace').hidden = true; $('friends-view').hidden = true; $('friend-badge').hidden = true;
  $('conversation-list').replaceChildren(); $('friend-sections').replaceChildren(); $('session-list').replaceChildren(); $('member-list').replaceChildren();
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
  $('self-name').textContent = user.username; $('self-avatar').textContent = avatar(user.username); $('admin-button').hidden = !user.is_admin;
  await refreshConversations(); connect();
}
function renderConversations() {
  const list = $('conversation-list'); list.replaceChildren();
  $('conversation-count').textContent = state.conversations.length;
  const q = $('conversation-filter').value.trim().toLowerCase();
  const filtered = state.conversations.filter(c => title(c).toLowerCase().includes(q));
  for (const c of filtered) {
    const button = element('button', `conversation-item${state.selected === c.id ? ' active' : ''}`);
    button.type = 'button'; button.setAttribute('aria-pressed', String(state.selected === c.id));
    button.append(element('span', 'avatar', avatar(title(c))));
    const detail = c.direct ? ({ ok: 'Direct message', not_friends: 'Not friends' }[c.status] || 'Blocked') : `${c.member_count} members · Group`;
    const label = element('div'); label.append(element('strong', '', title(c)), element('small', c.status === 'ok' ? '' : 'danger', detail)); button.append(label);
    button.onclick = () => selectConversation(c.id); list.append(button);
  }
  if (!filtered.length) list.append(element('p', 'list-empty', q ? 'No matching conversations.' : 'Your conversations will appear here.'));
}
async function refreshConversations() {
  const generation = state.generation;
  try {
    const conversations = await api('conversations');
    if (!state.user || generation !== state.generation) return;
    state.conversations = conversations;
    // Re-render so block status changes from the other party show up immediately.
    if (state.selected && !conversations.some(c => c.id === state.selected)) selectConversation(null); else renderSelected();
    renderConversations();
    await refreshFriends();
    if (state.selected && !$('member-panel').hidden) await loadMembers();
  } catch (error) { if (error.status === 401) signedOut(); else showError(error.message); }
}
function title(c) { return c.direct && c.peer ? c.peer : c.title; }
const blockedCopy = {
  blocked_by_me: ['You blocked this person', 'You can’t chat with someone you have blocked. Unblock them to continue this conversation.', 'Unblock'],
  blocked_by_them: ['You can’t chat with this person', 'This conversation is unavailable. You can no longer send messages here.', null],
  not_friends: ['You are no longer friends', 'Send a new friend request to chat again.', 'Send friend request'],
};
function selectConversation(id) {
  state.selected = id; if (id) $('friends-view').hidden = true;
  $('member-panel').hidden = true; $('workspace').classList.remove('sidebar-open'); $('menu-button').setAttribute('aria-expanded', 'false');
  renderSelected(); renderConversations();
}
function renderSelected() {
  const c = state.conversations.find(c => c.id === state.selected);
  const friends = !$('friends-view').hidden;
  const blocked = c && c.status !== 'ok' ? blockedCopy[c.status] : null;
  $('empty-state').hidden = !!c || friends; $('conversation-state').hidden = !c || !!blocked; $('chat-alert').hidden = !blocked;
  if (blocked) {
    $('chat-alert-title').textContent = blocked[0]; $('chat-alert-text').textContent = blocked[1];
    $('chat-alert-action').hidden = !blocked[2]; $('chat-alert-action').textContent = blocked[2] || '';
  }
  $('composer').hidden = !!blocked || friends;
  $('conversation-title').textContent = friends ? 'Friends' : c ? title(c) : 'Your private workspace';
  $('selected-title').textContent = c ? title(c) : '';
  $('conversation-subtitle').textContent = friends ? 'Requests, friends and blocked people.' : !c ? 'Make room for your people.' : c.direct ? (blocked ? 'Chat unavailable' : 'Direct message · Encryption not provisioned') : `${c.member_count} members · Encryption not provisioned`;
  $('header-avatar').textContent = c ? avatar(title(c)) : 'P';
  $('members-button').disabled = !c; $('leave-button').hidden = !c || c.direct;
  $('block-button').hidden = !c || !c.direct || c.status === 'blocked_by_me';
  $('home-button').classList.toggle('selected', !friends); $('friends-button').classList.toggle('selected', friends);
}
async function loadMembers() {
  const selected = state.selected;
  if (!selected) return;
  try {
    const members = await api(`conversations/${selected}/members`);
    if (state.selected !== selected || !state.user) return;
    const list = $('member-list'); list.replaceChildren();
    for (const member of members) {
      const row = element('div', 'member-row'); row.append(element('span', 'avatar', avatar(member.username)));
      const description = element('div'); description.append(element('strong', '', member.username), element('small', '', member.id === state.user.id ? 'You' : 'Member')); row.append(description); list.append(row);
    }
  } catch (error) { showError(error.message); }
}
async function friendAction(path, body, message) {
  try { await api(path, body ?? {}); if (message) toast(message); await refreshConversations(); }
  catch (error) { if (error.status === 401) signedOut(); else showError(error.message); }
}
function personRow(person, sub, actions) {
  const row = element('div', 'friend-row'); row.append(element('span', 'avatar', avatar(person.username)));
  const description = element('div'); description.append(element('strong', '', person.username), element('small', '', sub)); row.append(description);
  const buttons = element('div', 'friend-actions');
  for (const [label, className, handler] of actions) { const button = element('button', className, label); button.type = 'button'; button.onclick = async () => { button.disabled = true; await handler(); button.disabled = false; }; buttons.append(button); }
  row.append(buttons); return row;
}
function confirmBlock(person) {
  return confirm(`Block ${person.username}? Neither of you will be able to chat in your direct conversation, and they can't send you friend requests.`);
}
function renderFriends() {
  const f = state.friends; const root = $('friend-sections'); root.replaceChildren();
  $('friend-badge').hidden = !f.incoming.length; $('friend-badge').textContent = f.incoming.length > 9 ? '9+' : String(f.incoming.length);
  const block = p => [['Block', 'quiet danger', async () => { if (confirmBlock(p)) await friendAction(`friends/${p.id}/block`, {}, `${p.username} blocked.`); }]];
  const blockedIds = new Set(f.blocked.map(p => p.id));
  const sections = [
    ['REQUESTS', f.incoming, p => personRow(p, 'Wants to be your friend', [['Accept', 'primary small-button', () => friendAction(`friends/${p.id}/accept`, {}, `You and ${p.username} are now friends.`)], ['Decline', 'quiet', () => friendAction(`friends/${p.id}/remove`, {}, 'Request declined.')], ...block(p)])],
    ['FRIENDS', f.friends.filter(p => !blockedIds.has(p.id)), p => personRow(p, 'Friend', [['Message', 'quiet', async () => { await refreshConversations(); if (p.conversation_id) selectConversation(p.conversation_id); }], ['Remove', 'quiet', async () => { if (confirm(`Remove ${p.username} from your friends? You won't be able to chat until one of you sends a new request.`)) await friendAction(`friends/${p.id}/remove`, {}, 'Friend removed.'); }], ...block(p)])],
    ['SENT', f.outgoing, p => personRow(p, 'Request pending', [['Cancel', 'quiet', () => friendAction(`friends/${p.id}/remove`, {}, 'Request cancelled.')]])],
    ['BLOCKED', f.blocked, p => personRow(p, 'Blocked', [['Unblock', 'quiet', () => friendAction(`friends/${p.id}/unblock`, {}, `${p.username} unblocked.`)]])],
  ];
  for (const [heading, people, render] of sections) {
    if (!people.length && heading !== 'FRIENDS') continue;
    const section = element('section', 'friend-section'); section.append(element('div', 'section-label', `${heading} · ${people.length}`));
    if (!people.length) section.append(element('p', 'list-empty', 'No friends yet. Send a request above.'));
    for (const person of people) section.append(render(person));
    root.append(section);
  }
}
async function refreshFriends() {
  const generation = state.generation;
  try {
    const friends = await api('friends');
    if (!state.user || generation !== state.generation) return;
    state.friends = friends; renderFriends();
  } catch (error) { if (error.status === 401) signedOut(); else showError(error.message); }
}
function showFriends() {
  state.selected = null; $('friends-view').hidden = false; $('member-panel').hidden = true;
  $('workspace').classList.remove('sidebar-open'); renderSelected(); renderConversations(); refreshFriends();
}
function peerOf(c) { return { id: c.peer_id, username: c.peer }; }
function connect() {
  if (!state.user || state.socket || state.reconnect) return;
  const generation = state.generation;
  const socket = new WebSocket(`${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/api/events`); state.socket = socket;
  socket.onopen = () => { state.retry = 1000; $('connection').textContent = 'Connected'; $('connection').classList.add('online'); refreshConversations(); };
  socket.onmessage = event => {
    if (event.data !== 'refresh' || state.refreshTimer) return;
    state.refreshTimer = setTimeout(() => { state.refreshTimer = null; refreshConversations(); }, 200);
  };
  socket.onerror = () => socket.close();
  socket.onclose = () => {
    if (state.socket !== socket) return;
    state.socket = null; $('connection').textContent = 'Reconnecting'; $('connection').classList.remove('online');
    if (!state.user || generation !== state.generation) return;
    state.reconnect = setTimeout(async () => { state.reconnect = null; await refreshSession(); }, state.retry + Math.random() * 500);
    state.retry = Math.min(state.retry * 2, 30000);
  };
}
function openDialog(id) { $(id).showModal(); }
document.querySelectorAll('[data-close]').forEach(button => { button.onclick = () => button.closest('dialog').close(); });
function authMode(value) {
  state.registration = value; $('confirm-field').hidden = !value;
  $('auth-form').elements.confirmation.required = value;
  $('auth-form').elements.password.autocomplete = value ? 'new-password' : 'current-password';
  $('submit').textContent = value ? 'Sign up' : 'Sign in'; $('auth-heading').textContent = value ? 'Create your account' : 'Sign in';
  $('auth-description').textContent = value ? 'Choose a username and a strong password. No invitation needed.' : 'Enter your username and password to continue.';
  $('admin-help').hidden = value;
  $('login-tab').classList.toggle('active', !value); $('register-tab').classList.toggle('active', value);
  $('login-tab').setAttribute('aria-pressed', String(!value)); $('register-tab').setAttribute('aria-pressed', String(value));
  $('auth-status').textContent = ''; $('auth-form').elements.confirmation.value = '';
  $('password').type = 'password'; $('show-password').textContent = 'Show'; $('show-password').setAttribute('aria-pressed', 'false');
}
$('show-password').onclick = () => {
  const visible = $('password').type === 'password'; $('password').type = visible ? 'text' : 'password';
  $('show-password').textContent = visible ? 'Hide' : 'Show'; $('show-password').setAttribute('aria-pressed', String(visible));
};
$('login-tab').onclick = () => authMode(false); $('register-tab').onclick = () => authMode(true);
$('auth-form').onsubmit = async event => {
  event.preventDefault(); const button = $('submit'); if (button.disabled) return;
  const fields = event.target.elements;
  const username = fields.username.value.trim(); const password = fields.password.value;
  const passwordBytes = new TextEncoder().encode(password).length;
  let validation = '';
  if (!/^[a-z0-9_]{3,32}$/.test(username)) validation = 'Username must contain 3–32 lowercase letters, numbers or underscores.';
  else if (passwordBytes < 12 || passwordBytes > 128) validation = 'Password must contain 12–128 UTF-8 bytes. Use a strong, unique password.';
  else if (state.registration && password !== fields.confirmation.value) validation = 'Passwords do not match.';
  if (validation) { $('auth-status').textContent = validation; showError(validation); return; }
  button.disabled = true; button.textContent = state.registration ? 'Creating account…' : 'Signing in…';
  $('auth-form').setAttribute('aria-busy', 'true'); $('auth-status').textContent = '';
  try {
    await api(state.registration ? 'register' : 'login', { username, password });
    event.target.reset();
    // The server set an HttpOnly cookie; confirm the browser actually sends it back.
    let user;
    try { user = await api('me'); }
    catch (error) { throw new Error(error.status === 401 ? 'Signed in, but the browser did not keep the session cookie. Allow cookies for this site and open it via its HTTPS address.' : error.message); }
    state.generation++; showWorkspace(user);
  }
  catch (error) { $('auth-status').textContent = error.message; showError(error.message); }
  finally { fields.password.value = ''; fields.confirmation.value = ''; button.disabled = false; button.textContent = state.registration ? 'Sign up' : 'Sign in'; $('auth-form').setAttribute('aria-busy', 'false'); }
};
$('new-conversation').onclick = $('empty-create').onclick = () => { $('new-status').textContent = ''; openDialog('new-dialog'); };
$('conversation-form').onsubmit = async event => {
  event.preventDefault(); const button = event.target.querySelector('[type=submit]'); if (button.disabled) return; button.disabled = true; $('new-status').textContent = '';
  const usernames = [...new Set(event.target.elements.usernames.value.split(',').map(s => s.trim()).filter(Boolean))];
  try {
    const conversation = await api('conversations', { title: event.target.elements.title.value.trim(), usernames });
    $('new-dialog').close(); event.target.reset(); await refreshConversations(); selectConversation(conversation.id); toast('Group created. Encryption setup is still pending.');
  } catch (error) { $('new-status').textContent = error.message; if (error.status === 401) signedOut(); showError(error.message); }
  finally { button.disabled = false; }
};
$('conversation-filter').oninput = renderConversations;
$('members-button').onclick = async () => { $('member-panel').hidden = !$('member-panel').hidden; if (!$('member-panel').hidden) await loadMembers(); };
$('close-members').onclick = () => { $('member-panel').hidden = true; };
$('leave-button').onclick = async () => {
  if (!state.selected || !confirm('Leave this conversation? There is no rejoin flow in this build.')) return;
  try { await api(`conversations/${state.selected}/leave`, {}); selectConversation(null); await refreshConversations(); toast('You left the conversation.'); }
  catch (error) { showError(error.message); }
};
$('encryption-details').onclick = () => openDialog('crypto-dialog');
async function loadSessions() {
  const sessions = await api('sessions'); const list = $('session-list'); list.replaceChildren();
  for (const session of sessions) {
    const row = element('div', 'session-row'); const description = element('div');
    description.append(element('strong', '', `Session ${session.id.slice(0, 8)}`), element('small', '', `Created ${new Date(session.created_at).toLocaleString()}`), element('small', '', `Expires ${new Date(session.expires_at).toLocaleString()}`));
    const button = element('button', 'quiet danger', 'Revoke'); button.onclick = async () => {
      if (!confirm('Revoke this session? It may be your current session.')) return;
      button.disabled = true;
      try { await api(`sessions/${session.id}/revoke`, {}); await api('me'); await loadSessions(); toast('Session revoked.'); }
      catch (error) { if (error.status === 401) signedOut(); else { button.disabled = false; showError(error.message); } }
    };
    row.append(description, button); list.append(row);
  }
}
async function settings() { openDialog('settings-dialog'); try { await loadSessions(); } catch (error) { if (error.status === 401) signedOut(); else showError(error.message); } }
$('security-button').onclick = $('settings-button').onclick = settings;
$('home-button').onclick = () => { $('friends-view').hidden = true; selectConversation(null); };
$('friends-button').onclick = showFriends;
$('friend-form').onsubmit = async event => {
  event.preventDefault(); const button = event.target.querySelector('[type=submit]'); if (button.disabled) return;
  const username = $('friend-username').value.trim().toLowerCase();
  if (!/^[a-z0-9_]{3,32}$/.test(username)) { showError('Usernames contain 3–32 lowercase letters, numbers or underscores.'); return; }
  button.disabled = true;
  try {
    const result = await api('friends/requests', { username });
    $('friend-username').value = '';
    toast(result && result.accepted ? `${username} had already asked you. You are now friends.` : `Friend request sent to ${username}.`);
    await refreshConversations();
  } catch (error) { if (error.status === 401) signedOut(); else showError(error.message); }
  finally { button.disabled = false; }
};
$('block-button').onclick = async () => {
  const c = state.conversations.find(c => c.id === state.selected);
  if (!c || !c.direct || !confirmBlock(peerOf(c))) return;
  await friendAction(`friends/${c.peer_id}/block`, {}, `${c.peer} blocked.`);
};
$('chat-alert-action').onclick = async () => {
  const c = state.conversations.find(c => c.id === state.selected); if (!c) return;
  if (c.status === 'blocked_by_me') await friendAction(`friends/${c.peer_id}/unblock`, {}, `${c.peer} unblocked.`);
  else if (c.status === 'not_friends') {
    try { const r = await api('friends/requests', { username: c.peer }); toast(r && r.accepted ? `You and ${c.peer} are friends again.` : `Friend request sent to ${c.peer}.`); await refreshConversations(); }
    catch (error) { if (error.status === 401) signedOut(); else showError(error.message); }
  }
};
$('admin-button').onclick = () => openDialog('admin-dialog');
async function signout(all) {
  if (all && !confirm('Sign out every session, including this one?')) return;
  try { await api(all ? 'sessions/revoke-all' : 'logout', {}); signedOut(); toast('Signed out.'); }
  catch (error) { if (error.status === 401) signedOut(); else showError(error.message); }
}
$('logout').onclick = () => signout(false); $('revoke-all').onclick = () => signout(true);
$('menu-button').onclick = () => { const opened = $('workspace').classList.toggle('sidebar-open'); $('menu-button').setAttribute('aria-expanded', String(opened)); };
let theme = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
try { const saved = localStorage.getItem('private-chat-theme'); if (saved === 'light' || saved === 'dark') theme = saved; } catch {}
document.documentElement.dataset.theme = theme;
$('theme-button').onclick = () => { theme = theme === 'dark' ? 'light' : 'dark'; document.documentElement.dataset.theme = theme; try { localStorage.setItem('private-chat-theme', theme); } catch {} };
document.addEventListener('keydown', event => { if (event.key === 'Escape') { $('workspace').classList.remove('sidebar-open'); $('menu-button').setAttribute('aria-expanded', 'false'); $('member-panel').hidden = true; } });
document.addEventListener('visibilitychange', () => { if (!document.hidden && state.user) refreshSession(); });
refreshSession();
