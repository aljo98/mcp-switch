// MCP Kill Switch - PWA. No innerHTML: all content goes through textContent.
const app = document.getElementById('app');
// Labels for the scopes defined in src/util.ts (SCOPES); unknown scopes fall back to their id.
const SCOPE_LABEL = { sql: 'SQL database', memory: 'Memory / knowledge base' };
const scopesOf = () => pub?.scopes ?? Object.keys(SCOPE_LABEL);

let token = sessionStorage.getItem('sw_token') || '';
let pub = null;
let status = null;
let timer = null;
let toastTimer = null;
const params = new URLSearchParams(location.search);
let pendingAction = params.get('action');

// ---------------------------------------------------------------- helpers
const b64uToBuf = (s) => {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
};
const bufToB64u = (buf) => {
  let s = '';
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) if (c != null && c !== false) el.append(c.nodeType ? c : document.createTextNode(String(c)));
  return el;
}

function toast(msg, isErr = false) {
  document.querySelector('.toast')?.remove();
  const t = h('div', { class: `toast ${isErr ? 'err' : ''}`, role: 'status' }, msg);
  document.body.append(t);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.remove(), isErr ? 7000 : 3500);
}

const fmtTime = (ms) => (ms ? new Date(ms).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '–');
const fmtUntil = (ms) => new Date(ms).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });

async function api(path, { method = 'GET', body, headers = {}, noRetry = false } = {}) {
  const res = await fetch(`/api${path}`, {
    method,
    headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && data.needReauth && !noRetry) {
    await login();
    return api(path, { method, body, headers, noRetry: true });
  }
  if (res.status === 401) {
    token = '';
    sessionStorage.removeItem('sw_token');
  }
  if (!res.ok) throw Object.assign(new Error(data.error || `Error ${res.status}`), { status: res.status, data });
  return data;
}

// ---------------------------------------------------------------- WebAuthn
function decodeCreationOptions(o) {
  return {
    ...o,
    challenge: b64uToBuf(o.challenge),
    user: { ...o.user, id: b64uToBuf(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) })),
  };
}
const regJson = (c) => ({
  id: c.id,
  rawId: bufToB64u(c.rawId),
  type: c.type,
  authenticatorAttachment: c.authenticatorAttachment,
  clientExtensionResults: c.getClientExtensionResults(),
  response: {
    clientDataJSON: bufToB64u(c.response.clientDataJSON),
    attestationObject: bufToB64u(c.response.attestationObject),
    transports: c.response.getTransports ? c.response.getTransports() : undefined,
  },
});
const authJson = (c) => ({
  id: c.id,
  rawId: bufToB64u(c.rawId),
  type: c.type,
  authenticatorAttachment: c.authenticatorAttachment,
  clientExtensionResults: c.getClientExtensionResults(),
  response: {
    clientDataJSON: bufToB64u(c.response.clientDataJSON),
    authenticatorData: bufToB64u(c.response.authenticatorData),
    signature: bufToB64u(c.response.signature),
    userHandle: c.response.userHandle ? bufToB64u(c.response.userHandle) : undefined,
  },
});

async function register(headers, label) {
  const begin = await api('/reg/begin', { method: 'POST', body: {}, headers });
  const cred = await navigator.credentials.create({ publicKey: decodeCreationOptions(begin.options) });
  return api('/reg/finish', { method: 'POST', body: { challengeId: begin.challengeId, response: regJson(cred), label } });
}

async function login() {
  const begin = await api('/auth/begin', { method: 'POST', body: {}, noRetry: true });
  const o = begin.options;
  const cred = await navigator.credentials.get({
    publicKey: { ...o, challenge: b64uToBuf(o.challenge), allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) })) },
  });
  const res = await api('/auth/finish', { method: 'POST', body: { challengeId: begin.challengeId, response: authJson(cred) }, noRetry: true });
  token = res.token;
  sessionStorage.setItem('sw_token', token);
}

// ---------------------------------------------------------------- views
function render(...nodes) {
  app.replaceChildren(...nodes);
}

function viewEnroll() {
  const tokenInput = h('input', { type: 'password', placeholder: 'ENROLL_TOKEN (from the Cloudflare secret)', autocomplete: 'off' });
  const label = h('input', { type: 'text', placeholder: 'Passkey label (e.g. phone)', value: 'phone' });
  render(
    h('h1', {}, 'MCP Kill Switch'),
    h('div', { class: 'card' },
      h('p', {}, 'First-time setup. You will create a passkey (phone biometrics or PIN) that is the only thing able to unlock MCP.'),
      h('div', { class: 'row' }, tokenInput),
      h('div', { class: 'row', style: 'margin-top:8px' }, label),
      h('div', { class: 'row', style: 'margin-top:12px' },
        h('button', { class: 'primary big', onclick: async () => {
          try {
            const r = await register({ 'x-enroll-token': tokenInput.value.trim() }, label.value || 'phone');
            viewRecovery(r.recoveryCode, true);
          } catch (e) { toast(e.message, true); }
        } }, 'Register passkey'))),
    h('p', { class: 'muted' }, 'Domain: ', location.host),
  );
}

function viewRecovery(code, thenLogin) {
  render(
    h('h1', {}, 'Recovery code'),
    h('div', { class: 'card' },
      h('p', {}, 'Store this code somewhere safe (password manager, safe). It lets you register a new passkey if you lose your phone. It is shown only once.'),
      h('div', { class: 'code' }, code),
      h('div', { class: 'row', style: 'margin-top:12px' },
        h('button', { class: 'primary big', onclick: async () => { if (thenLogin) await boot(); else await refresh(); } }, 'I saved the code'))),
  );
}

function viewLogin(enrolledInfo) {
  const rec = h('input', { type: 'text', placeholder: 'Recovery code (XXXXX-XXXXX-…)', autocomplete: 'off' });
  render(
    h('h1', {}, 'MCP Kill Switch'),
    h('div', { class: 'card' },
      h('button', { class: 'primary big', onclick: async () => {
        try { await login(); await refresh(); } catch (e) { toast(e.message, true); }
      } }, 'Sign in with biometrics'),
      pendingAction === 'lock-all' ? h('p', { class: 'muted' }, 'Everything is locked right after sign-in.') : null),
    h('details', { class: 'card' },
      h('summary', {}, 'I lost my phone (recovery code)'),
      h('p', { class: 'muted' }, 'Using the code revokes all old passkeys and locks everything.'),
      rec,
      h('div', { class: 'row', style: 'margin-top:8px' },
        h('button', { onclick: async () => {
          try {
            const r = await register({ 'x-recovery': rec.value.trim() }, 'recovered');
            viewRecovery(r.recoveryCode, true);
          } catch (e) { toast(e.message, true); }
        } }, 'Register new passkey'))),
  );
}

function scopeCard(scope) {
  const st = status.state[scope];
  const locked = st.until <= status.now;
  const unlockBtn = (label, ttl) => h('button', { class: 'small', onclick: () => doSwitch('unlock', [scope], ttl) }, label);
  return h('div', { class: 'card' },
    h('div', { class: 'row' },
      h('strong', { class: 'grow' }, SCOPE_LABEL[scope] ?? scope),
      h('span', { class: `chip ${locked ? 'locked' : 'ok'}` }, locked ? 'LOCKED' : `UNLOCKED until ${fmtUntil(st.until)}`)),
    h('div', { class: 'row', style: 'margin-top:10px' },
      unlockBtn('Unlock 15 min', 900), unlockBtn('1 h', 3600), unlockBtn('8 h', 28800),
      h('button', { class: 'small danger', disabled: locked, onclick: () => doSwitch('lock', [scope]) }, 'Lock')));
}

function deviceRow(d) {
  const scopes = scopesOf().map((s) => h('label', { class: 'check' }, h('input', { type: 'checkbox', value: s, checked: true }), s));
  const pending = d.status === 'pending';
  return h('div', { class: 'log' },
    h('div', { class: 'row' },
      h('strong', {}, d.name),
      h('span', { class: `chip ${d.status === 'approved' ? 'ok' : d.status === 'pending' ? 'warn' : 'locked'}` }, d.status),
      d.connected ? h('span', { class: 'chip ok' }, 'connected') : null),
    h('div', { class: 'mono' }, d.fingerprint),
    h('div', { class: 'muted' }, `scopes: ${d.scopes.join(', ') || '–'} · last seen: ${fmtTime(d.last_seen)}`),
    d.last_hash ? h('div', { class: 'mono muted' }, `code: ${d.last_hash.slice(0, 16)}…`) : null,
    pending
      ? h('div', { class: 'row', style: 'margin-top:6px' }, ...scopes,
          h('button', { class: 'small primary', onclick: () => deviceAction('approve', d, scopes.filter((l) => l.firstChild.checked).map((l) => l.firstChild.value)) }, 'Approve (compare the fingerprint!)'))
      : d.status === 'approved'
        ? h('div', { class: 'row', style: 'margin-top:6px' }, h('button', { class: 'small danger', onclick: () => deviceAction('revoke', d) }, 'Revoke'))
        : null);
}

function hashesSection() {
  const approvedKey = new Set(status.hashes.map((x) => `${x.scope}:${x.hash}`));
  const toApprove = status.seenHashes.filter((x) => !approvedKey.has(`${x.scope}:${x.hash}`));
  return h('div', { class: 'card' },
    h('label', { class: 'check' },
      h('input', { type: 'checkbox', checked: status.hashEnforce, onchange: (e) => setPolicy(e.target.checked) }),
      'Enforce approved hashes (lease only for approved MCP code)'),
    h('p', { class: 'muted' }, 'First approve the hashes MCP reports, then turn enforcement on.'),
    h('h2', {}, 'Approved'),
    status.hashes.length ? status.hashes.map((x) => h('div', { class: 'log' },
      h('div', { class: 'row' }, h('strong', {}, x.scope), h('span', { class: 'muted' }, x.label || ''),
        h('button', { class: 'small', onclick: () => hashAction('remove', x.scope, x.hash) }, 'Remove')),
      h('div', { class: 'mono' }, x.hash))) : h('p', { class: 'muted' }, 'None approved yet.'),
    h('h2', {}, 'Seen, not yet approved'),
    toApprove.length ? toApprove.map((x) => h('div', { class: 'log' },
      h('div', { class: 'row' }, h('strong', {}, `${x.scope} · ${x.device}`),
        h('button', { class: 'small primary', onclick: () => hashAction('approve', x.scope, x.hash, x.device) }, 'Approve')),
      h('div', { class: 'mono' }, x.hash))) : h('p', { class: 'muted' }, 'No new ones.'));
}

function viewDashboard() {
  render(
    h('h1', {}, 'MCP Kill Switch', h('button', { class: 'small', onclick: logout }, 'Odjava')),
    h('div', { class: 'row' },
      h('button', { class: 'danger big grow', onclick: () => doSwitch('lock', scopesOf()) }, 'LOCK ALL'),
      h('button', { class: 'primary big grow', onclick: () => doSwitch('unlock', scopesOf(), 3600) }, 'Unlock all 1 h')),
    h('h2', {}, 'Scopes'),
    ...scopesOf().map(scopeCard),
    h('h2', {}, 'Devices (MCP servers, bridges)'),
    h('div', { class: 'card' }, status.devices.length ? status.devices.map(deviceRow) : h('p', { class: 'muted' }, 'No devices yet. On the computer run: node client/killswitch-cli.mjs enroll <name> --url <this site>')),
    h('h2', {}, 'Code integrity (hash)'),
    hashesSection(),
    h('h2', {}, 'Passkeys'),
    h('div', { class: 'card' },
      status.credentials.map((c) => h('div', { class: 'log row' }, h('span', { class: 'grow' }, `${c.label} · ${fmtTime(c.created)}`),
        h('button', { class: 'small', onclick: () => credAction('remove', c.id) }, 'Remove'))),
      h('div', { class: 'row', style: 'margin-top:8px' },
        h('button', { class: 'small', onclick: credAdd }, 'Add passkey'),
        h('button', { class: 'small', onclick: regenRecovery }, 'New recovery code'))),
    h('h2', {}, 'Audit log'),
    h('div', { class: 'card' }, status.audit.map((a) => h('div', { class: 'log' }, h('span', { class: 'muted' }, `${fmtTime(a.ts)} · ${a.actor} · `), h('strong', {}, a.action), ` ${a.detail ?? ''}`))),
  );
}

// ---------------------------------------------------------------- actions
async function doSwitch(action, scopes, ttl) {
  try {
    await api('/switch', { method: 'POST', body: { action, scopes, ttl } });
    toast(action === 'lock' ? 'Locked' : 'Unlocked');
    await refresh();
  } catch (e) { toast(e.message, true); }
}
async function deviceAction(kind, d, scopes) {
  try {
    await api(`/device/${kind}`, { method: 'POST', body: { name: d.name, fingerprint: d.fingerprint, scopes } });
    await refresh();
  } catch (e) { toast(e.message, true); }
}
async function hashAction(kind, scope, hash, label) {
  try {
    await api(`/hash/${kind}`, { method: 'POST', body: { scope, hash, label } });
    await refresh();
  } catch (e) { toast(e.message, true); }
}
async function setPolicy(on) {
  try { await api('/policy', { method: 'POST', body: { hashEnforce: on } }); await refresh(); } catch (e) { toast(e.message, true); await refresh(); }
}
async function credAction(kind, id) {
  try { await api(`/credential/${kind}`, { method: 'POST', body: { id } }); await refresh(); } catch (e) { toast(e.message, true); }
}
async function credAdd() {
  try { await register({}, prompt('Label for the new passkey', 'second key') || 'passkey'); toast('Passkey added'); await refresh(); } catch (e) { toast(e.message, true); }
}
async function regenRecovery() {
  try { const r = await api('/recovery/regenerate', { method: 'POST', body: {} }); viewRecovery(r.recoveryCode, false); } catch (e) { toast(e.message, true); }
}
async function logout() {
  try { await api('/logout', { method: 'POST', body: {} }); } catch { /* ignore */ }
  token = '';
  sessionStorage.removeItem('sw_token');
  clearInterval(timer);
  await boot();
}

async function refresh() {
  try {
    status = await api('/status');
  } catch (e) {
    if (e.status === 401) return boot();
    return toast(e.message, true);
  }
  if (pendingAction === 'lock-all') {
    pendingAction = null;
    history.replaceState({}, '', '/');
    await doSwitch('lock', scopesOf());
    return;
  }
  const active = document.activeElement;
  if (active && ['INPUT', 'TEXTAREA'].includes(active.tagName) && app.contains(active)) return; // do not interrupt typing
  viewDashboard();
  clearInterval(timer);
  timer = setInterval(() => { if (!document.hidden) refresh(); }, 5000);
}

async function boot() {
  try {
    pub = await api('/public');
  } catch (e) {
    return render(h('p', {}, `Server unreachable: ${e.message}`));
  }
  if (!pub.enrolled) return viewEnroll();
  if (token) {
    try { await refresh(); return; } catch { /* session invalid */ }
  }
  viewLogin();
  if (pendingAction === 'lock-all') {
    // Quick shortcut: require sign-in right away, then lock.
    try { await login(); await refresh(); } catch (e) { toast(e.message, true); }
  }
}

if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
boot();
