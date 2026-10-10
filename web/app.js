'use strict';
const $ = id => document.getElementById(id);
const state = { user: null, conversations: [], selected: null, registration: false, socket: null, reconnect: null, refreshTimer: null, generation: 0, retry: 1000 };
let toastTimer;
function toast(message) { $('toast').textContent = message; $('toast').hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => { $('toast').hidden = true; }, 6000); }
async function api(path, body) {
  const response = await fetch(`/api/${path}`, { method: body === undefined ? 'GET' : 'POST', credentials: 'same-origin', headers: body === undefined ? {} : { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  if (!response.ok) {
    const messages = { 400: 'Check the name and usernames. All invited accounts must exist.', 401: 'Invalid credentials or expired session.', 403: 'This request or invitation is not permitted.', 404: 'Not found or no longer accessible.', 409: 'This username is unavailable.', 429: 'Too many requests. Please wait one minute.', 503: 'Server is busy. Please try again.' };
    const error = new Error(messages[response.status] || 'Request failed. Please try again later.'); error.status = response.status; throw error;
  }
  return response.status === 204 ? null : response.json();
}
function element(tag, className, text) { const el = document.createElement(tag); if (className) el.className = className; if (text !== undefined) el.textContent = text; return el; }
function avatar(name) { return name.slice(0, 2).toUpperCase(); }
function disconnect() { clearTimeout(state.reconnect); clearTimeout(state.refreshTimer); if (state.socket) { state.socket.onclose = null; state.socket.close(); state.socket = null; } }
function signedOut() {
  disconnect(); state.generation++; state.user = null; state.conversations = []; state.selected = null;
  $('auth').hidden = false; $('workspace').hidden = true;
  $('conversation-list').replaceChildren(); $('session-list').replaceChildren(); $('member-list').replaceChildren();
  $('invitation-key').value = ''; $('invitation-output').hidden = true; $('copy-invitation').hidden = true;
  document.querySelectorAll('dialog[open]').forEach(dialog => dialog.close());
}
async function refreshSession() {
  let user;
  try { user = await api('me'); }
  catch (error) { if (error.status === 401) signedOut(); else toast(error.message); return; }
  state.user = user; $('auth').hidden = true; $('workspace').hidden = false;
  $('self-name').textContent = user.username; $('self-avatar').textContent = avatar(user.username); $('admin-button').hidden = !user.is_admin;
  await refreshConversations(); connect();
}
function renderConversations() {
  const list = $('conversation-list'); list.replaceChildren();
  $('conversation-count').textContent = state.conversations.length;
  const q = $('conversation-filter').value.trim().toLowerCase();
  const filtered = state.conversations.filter(c => c.title.toLowerCase().includes(q));
  for (const c of filtered) {
    const button = element('button', `conversation-item${state.selected === c.id ? ' active' : ''}`);
    button.type = 'button'; button.setAttribute('aria-pressed', String(state.selected === c.id));
    button.append(element('span', 'avatar', avatar(c.title)));
    const label = element('div'); label.append(element('strong', '', c.title), element('small', '', `${c.member_count} members · Setup pending`)); button.append(label);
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
    if (state.selected && !conversations.some(c => c.id === state.selected)) selectConversation(null);
    renderConversations();
    if (state.selected && !$('member-panel').hidden) await loadMembers();
  } catch (error) { if (error.status === 401) signedOut(); else toast(error.message); }
}
function selectConversation(id) {
  state.selected = id; const c = state.conversations.find(c => c.id === id);
  $('empty-state').hidden = !!c; $('conversation-state').hidden = !c;
  $('conversation-title').textContent = c ? c.title : 'Your private workspace';
  $('selected-title').textContent = c ? c.title : '';
  $('conversation-subtitle').textContent = c ? `${c.member_count} members · Encryption not provisioned` : 'Make room for your people.';
  $('header-avatar').textContent = c ? avatar(c.title) : 'P';
  $('members-button').disabled = !c; $('leave-button').hidden = !c;
  $('member-panel').hidden = true; $('workspace').classList.remove('sidebar-open'); $('menu-button').setAttribute('aria-expanded', 'false'); renderConversations();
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
  } catch (error) { toast(error.message); }
}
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
  state.registration = value; $('invite-field').hidden = !value;
  $('auth-form').elements.invitation.required = value; $('auth-form').elements.password.autocomplete = value ? 'new-password' : 'current-password';
  $('submit').textContent = value ? 'Create account →' : 'Sign in →'; $('auth-heading').textContent = value ? 'You’re invited.' : 'Welcome back.';
  $('login-tab').classList.toggle('active', !value); $('register-tab').classList.toggle('active', value); $('auth-status').textContent = '';
}
$('login-tab').onclick = () => authMode(false); $('register-tab').onclick = () => authMode(true);
$('auth-form').onsubmit = async event => {
  event.preventDefault(); const button = $('submit'); if (button.disabled) return; button.disabled = true; $('auth-status').textContent = '';
  const fields = event.target.elements; const body = { username: fields.username.value, password: fields.password.value };
  if (state.registration) body.invitation = fields.invitation.value;
  try { await api(state.registration ? 'register' : 'login', body); event.target.reset(); state.generation++; await refreshSession(); }
  catch (error) { $('auth-status').textContent = error.message; }
  finally { fields.password.value = ''; button.disabled = false; }
};
$('new-conversation').onclick = $('empty-create').onclick = () => { $('new-status').textContent = ''; openDialog('new-dialog'); };
$('conversation-form').onsubmit = async event => {
  event.preventDefault(); const button = event.target.querySelector('[type=submit]'); if (button.disabled) return; button.disabled = true; $('new-status').textContent = '';
  const usernames = [...new Set(event.target.elements.usernames.value.split(',').map(s => s.trim()).filter(Boolean))];
  try {
    const conversation = await api('conversations', { title: event.target.elements.title.value.trim(), usernames });
    $('new-dialog').close(); event.target.reset(); await refreshConversations(); selectConversation(conversation.id); toast('Conversation created. Encryption setup is still pending.');
  } catch (error) { $('new-status').textContent = error.message; }
  finally { button.disabled = false; }
};
$('conversation-filter').oninput = renderConversations;
$('members-button').onclick = async () => { $('member-panel').hidden = !$('member-panel').hidden; if (!$('member-panel').hidden) await loadMembers(); };
$('close-members').onclick = () => { $('member-panel').hidden = true; };
$('leave-button').onclick = async () => {
  if (!state.selected || !confirm('Leave this conversation? There is no rejoin flow in this build.')) return;
  try { await api(`conversations/${state.selected}/leave`, {}); selectConversation(null); await refreshConversations(); toast('You left the conversation.'); }
  catch (error) { toast(error.message); }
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
      catch (error) { if (error.status === 401) signedOut(); else { button.disabled = false; toast(error.message); } }
    };
    row.append(description, button); list.append(row);
  }
}
async function settings() { openDialog('settings-dialog'); try { await loadSessions(); } catch (error) { if (error.status === 401) signedOut(); else toast(error.message); } }
$('security-button').onclick = $('settings-button').onclick = settings;
$('home-button').onclick = () => { selectConversation(null); };
$('admin-button').onclick = () => { $('invitation-key').value = ''; $('invitation-output').hidden = true; $('copy-invitation').hidden = true; openDialog('admin-dialog'); };
$('admin-dialog').addEventListener('close', () => { $('invitation-key').value = ''; });
$('generate-invitation').onclick = async () => {
  const button = $('generate-invitation'); button.disabled = true;
  try { const result = await api('admin/invitations', {}); $('invitation-key').value = result.invitation; $('invitation-output').hidden = false; $('copy-invitation').hidden = false; }
  catch (error) { toast(error.message); } finally { button.disabled = false; }
};
$('copy-invitation').onclick = async () => { try { await navigator.clipboard.writeText($('invitation-key').value); toast('Invitation copied.'); } catch { $('invitation-key').select(); toast('Select and copy the invitation manually.'); } };
async function signout(all) {
  if (all && !confirm('Sign out every session, including this one?')) return;
  try { await api(all ? 'sessions/revoke-all' : 'logout', {}); signedOut(); toast('Signed out.'); }
  catch (error) { if (error.status === 401) signedOut(); else toast(error.message); }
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
