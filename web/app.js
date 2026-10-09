'use strict';
const $ = id => document.getElementById(id);
let registration = false;
let busy = false;
async function request(path, body) {
  const response = await fetch(`/api/${path}`, { method: body === undefined ? 'GET' : 'POST', credentials: 'same-origin', headers: body === undefined ? {} : { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  if (!response.ok) throw new Error(response.status === 429 ? 'Too many attempts. Wait one minute.' : response.status === 401 ? 'Invalid credentials or expired session.' : response.status === 403 ? 'Invitation or request rejected.' : response.status === 409 ? 'Username is unavailable.' : 'Request failed. Try again later.');
  return response.status === 204 ? null : response.json();
}
async function refresh() {
  try { const user = await request('me'); $('identity').textContent = `Welcome, ${user.username}`; $('auth').hidden = true; $('account').hidden = false; }
  catch (error) { $('auth').hidden = false; $('account').hidden = true; }
}
function mode(value) {
  registration = value; $('invite-field').hidden = !value;
  $('form').elements.invitation.required = value;
  $('form').elements.password.autocomplete = value ? 'new-password' : 'current-password';
  $('submit').textContent = value ? 'Create account' : 'Sign in'; $('status').textContent = '';
}
$('login-tab').onclick = () => mode(false);
$('register-tab').onclick = () => mode(true);
$('form').onsubmit = async event => {
  event.preventDefault(); if (busy) return;
  busy = true; $('submit').disabled = true; $('status').textContent = '';
  const fields = $('form').elements;
  const body = { username: fields.username.value, password: fields.password.value };
  if (registration) body.invitation = fields.invitation.value;
  try { await request(registration ? 'register' : 'login', body); $('form').reset(); await refresh(); }
  catch (error) { $('status').textContent = error.message; }
  finally { fields.password.value = ''; busy = false; $('submit').disabled = false; }
};
async function signout(all) {
  try { await request(all ? 'sessions/revoke-all' : 'logout', {}); await refresh(); $('status').textContent = 'Signed out.'; }
  catch (error) { $('status').textContent = error.message; }
}
$('logout').onclick = () => signout(false);
$('revoke').onclick = () => { if (confirm('Sign out every session, including this one?')) signout(true); };
refresh();
