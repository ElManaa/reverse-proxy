const $ = (id) => document.getElementById(id);

// Builds an element. Text is always set as text, never as HTML.
function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  for (const [k, v] of Object.entries(props.data ?? {})) node.dataset[k] = v;
  node.append(...children.filter((c) => c !== null && c !== undefined && c !== ''));
  return node;
}

let me = null;        // who is logged in, and the form defaults
let apps = [];
let shown = '';       // what the list currently displays
let editing = null;   // app being edited, null for a new one
let logsFor = null;

// ---- server ----

async function api(method, path, body) {
  let res;
  try {
    res = await fetch('/api' + path, {
      method,
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error('The dashboard server cannot be reached.');
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== '/login') {
    showLogin('Your session has ended. Log in to continue.');
  }
  if (!res.ok) throw new Error(data.error ?? `The server answered ${res.status}.`);
  return data;
}

let toastTimer;
function toast(text) {
  $('toast').textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('toast').textContent = ''; }, 5000);
}

// Runs an action from a button and reports a failure.
async function run(button, action) {
  button.disabled = true;
  try { await action(); } catch (e) { toast(e.message); } finally { button.disabled = false; }
}

// ---- login ----

function showLogin(reason) {
  me = null;
  document.querySelectorAll('dialog[open]').forEach((d) => d.close());
  $('dashboard').hidden = true;
  $('login').hidden = false;
  if (reason) $('login-reason').textContent = reason;
  $('password').focus();
}

// Set when a visitor was sent here from a protected app.
function nextStop() {
  const next = new URLSearchParams(location.search).get('next');
  return next?.startsWith('/gate?') ? next : null;
}

$('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const button = e.target.querySelector('button');
  $('login-error').textContent = '';
  button.disabled = true;
  try {
    await api('POST', '/login', { password: $('password').value });
    $('password').value = '';
    if (nextStop()) { location.href = nextStop(); return; }
    await start();
  } catch (err) {
    $('login-error').textContent = err.message;
    $('password').select();
  } finally {
    button.disabled = false;
  }
});

$('logout').addEventListener('click', (e) => run(e.target, async () => {
  await api('POST', '/logout');
  showLogin('You are logged out.');
}));

async function start() {
  const info = await api('GET', '/me');
  if (!info.logged_in) {
    showLogin(nextStop() ? 'Log in to open this app.' : '');
    return;
  }
  me = info;
  $('base-domain').textContent = me.base_domain;
  $('login').hidden = true;
  $('dashboard').hidden = false;
  await refresh();
}

// ---- app list ----

const statusText = { active: 'Active', error: 'Error', disabled: 'Off', unknown: 'Checking' };
const bare = (url) => url.replace(/^https?:\/\//, '');

function ago(iso) {
  const s = Math.round((Date.now() - new Date(iso)) / 1000);
  if (s < 60) return 'just now';
  const f = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
  if (s < 3600) return f.format(-Math.round(s / 60), 'minute');
  if (s < 86400) return f.format(-Math.round(s / 3600), 'hour');
  return f.format(-Math.round(s / 86400), 'day');
}

async function refresh() {
  try {
    apps = await api('GET', '/apps');
    $('offline').hidden = true;
  } catch (e) {
    if (me) { $('offline').textContent = e.message; $('offline').hidden = false; }
    return;
  }
  render();
}

function render() {
  const next = JSON.stringify(apps) + Math.floor(Date.now() / 60000);
  if (next === shown) return;
  shown = next;
  const focused = document.activeElement?.dataset?.key;
  $('apps').replaceChildren(...apps.map(row));
  $('empty').hidden = apps.length > 0;
  $('add').hidden = apps.length === 0;
  if (focused) document.querySelector(`[data-key="${CSS.escape(focused)}"]`)?.focus();
}

function row(a) {
  const h = a.health;
  const on = a.enabled;
  const button = (label, name, onclick) =>
    el('button', { type: 'button', textContent: label, ariaLabel: `${label} ${a.name}`, data: { key: `${a.id}-${name}` }, onclick });

  const facts = [a.require_login ? 'Login required' : 'Open to anyone', `${h.requests.toLocaleString('en')} ${h.requests === 1 ? 'request' : 'requests'}`];
  if (on && h.checked_at) facts.push(`Checked ${ago(h.checked_at)}`, `${h.latency_ms} ms`);

  let problem = null;
  if (on && h.status === 'error') {
    problem = el('p', { className: 'problem bad', textContent: h.last_error });
  } else if (on && h.note) {
    problem = el('p', { className: 'problem', textContent: h.note });
  } else if (on && h.last_error) {
    problem = el('p', { className: 'problem hint', textContent: `Last error, ${ago(h.last_error_at)}: ${h.last_error}` });
  }

  return el('li', { className: on ? 'app' : 'app off' },
    el('div', { className: `status ${h.status}`, textContent: statusText[h.status] }),
    el('div', {},
      el('h2', { textContent: a.name }),
      el('div', { className: 'route mono' },
        el('a', { href: a.public_url + '/', target: '_blank', rel: 'noopener', textContent: bare(a.public_url), data: { key: `${a.id}-open` } }),
        el('span', { className: 'arrow', textContent: '→', ariaLabel: 'forwards to' }),
        el('span', { className: 'to', textContent: a.target_url })),
      el('div', { className: 'facts' }, ...facts.map((f) => el('span', { textContent: f }))),
      problem),
    el('div', { className: 'app-actions' },
      button(on ? 'Turn off' : 'Turn on', 'toggle', (e) => run(e.target, async () => {
        await api('POST', `/apps/${a.id}/enabled`, { enabled: !on });
        toast(on ? `${a.name} is off.` : `${a.name} is on.`);
        await refresh();
      })),
      on ? button('Check now', 'check', (e) => run(e.target, async () => {
        const { health } = await api('POST', `/apps/${a.id}/check`);
        toast(health.status === 'error' ? `${a.name} has a problem.` : `${a.name} answered in ${health.latency_ms} ms.`);
        await refresh();
      })) : null,
      button('Logs', 'logs', () => openLogs(a)),
      button('Edit', 'edit', () => openEditor(a)),
      button('Delete', 'delete', () => remove(a))));
}

async function remove(a) {
  const yes = await confirmBox(`Delete ${a.name}?`,
    `${bare(a.public_url)} stops working and its access log is deleted. The target app itself is not affected.`, 'Delete app');
  if (!yes) return;
  try {
    await api('DELETE', `/apps/${a.id}`);
    toast(`${a.name} was deleted.`);
  } catch (e) { toast(e.message); }
  await refresh();
}

function confirmBox(title, text, action) {
  const d = $('confirm');
  $('confirm-title').textContent = title;
  $('confirm-text').textContent = text;
  $('confirm-yes').textContent = action;
  d.returnValue = 'no';
  d.showModal();
  return new Promise((done) => d.addEventListener('close', () => done(d.returnValue === 'yes'), { once: true }));
}

// ---- editor ----

const form = $('editor-form');
const fields = form.elements;
const texts = ['name', 'target_url', 'slug', 'page_title'];
const numbers = ['timeout_seconds', 'max_body_mb', 'rate_limit_rpm'];
const checks = ['enabled', 'require_login', 'strip_prefix', 'websocket', 'rewrite_cookies', 'rewrite_body', 'forward_headers', 'browser_fingerprint', 'hide_favicon', 'stealth', 'insecure_tls', 'access_log'];

function openEditor(a) {
  editing = a;
  const v = a ?? me.defaults;
  $('editor-title').textContent = a ? `Edit ${a.name}` : 'Add app';
  $('editor-save').textContent = a ? 'Save changes' : 'Add app';
  $('editor-error').textContent = '';
  for (const n of [...texts, ...numbers]) fields[n].value = v[n] ?? '';
  for (const n of checks) fields[n].checked = v[n];
  fields.mode.value = v.mode;
  for (const side of ['request', 'response']) {
    fields[`${side}_filter_mode`].value = v[`${side}_filter`].mode;
    fields[`${side}_filter_names`].value = (v[`${side}_filter`].names ?? []).join('\n');
  }
  $('headers').replaceChildren();
  (v.request_headers ?? []).forEach((h) => addHeader(h.name, h.value));
  form.querySelectorAll('details').forEach((d) => { d.open = false; });
  syncEditor();
  $('editor').showModal();
  form.querySelector('.sheet-body').scrollTop = 0;
  fields.name.focus();
}

function addHeader(name = '', value = '') {
  const r = el('div', { className: 'header-row' },
    el('input', { className: 'mono', value: name, placeholder: 'Authorization', ariaLabel: 'Header name', spellcheck: false, autocomplete: 'off' }),
    el('input', { className: 'mono', value, placeholder: 'Bearer …', ariaLabel: 'Header value', spellcheck: false, autocomplete: 'off' }),
    el('button', { type: 'button', textContent: 'Remove', onclick: () => r.remove() }));
  $('headers').append(r);
  return r;
}
$('header-add').addEventListener('click', () => addHeader().querySelector('input').focus());

// Shows the address the app will get, and only the options that apply.
function syncEditor() {
  const path = fields.mode.value === 'path';
  const [scheme, host] = me.origin.split('://');
  $('addr-before').textContent = path ? `${host}/` : `${scheme}://`;
  $('addr-after').textContent = path ? '' : `.${host}`;
  $('mode-hint').textContent = path
    ? 'Works for simple apps. Most SaaS tools expect to own the whole address and need a subdomain.'
      + (me.subdomains ? '' : ' Subdomains need your own domain on this server. The README explains how to add one.')
    : 'Recommended. The app gets an address of its own, which is what SaaS tools expect.';
  $('mode-subdomain').hidden = !me.subdomains && path;
  $('strip-row').hidden = !path;
  $('strip-hint').textContent = `/${fields.slug.value || 'coco'}/inbox reaches the app as /inbox. Turn off if the app already lives under that path.`;
  for (const side of ['request', 'response']) {
    fields[`${side}_filter_names`].hidden = fields[`${side}_filter_mode`].value === 'off';
  }
}
form.addEventListener('input', syncEditor);

// Suggests an address from the name while a new app has none.
let suggested = '';
fields.name.addEventListener('input', () => {
  if (editing || (fields.slug.value && fields.slug.value !== suggested)) return;
  suggested = fields.name.value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 63);
  fields.slug.value = suggested;
});

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const a = { mode: fields.mode.value };
  for (const n of texts) a[n] = fields[n].value;
  for (const n of checks) a[n] = fields[n].checked;
  for (const n of numbers) a[n] = Math.trunc(Number(fields[n].value || 0));
  for (const side of ['request', 'response']) {
    a[`${side}_filter`] = {
      mode: fields[`${side}_filter_mode`].value,
      names: fields[`${side}_filter_names`].value.split(/[\n,]/),
    };
  }
  a.request_headers = [...$('headers').children].map((r) => {
    const [name, value] = r.querySelectorAll('input');
    return { name: name.value, value: value.value };
  });

  $('editor-error').textContent = '';
  $('editor-save').disabled = true;
  try {
    const saved = await (editing ? api('PUT', `/apps/${editing.id}`, a) : api('POST', '/apps', a));
    $('editor').close();
    toast(editing ? `${saved.name} was saved.` : `${saved.name} is ready at ${bare(saved.public_url)}.`);
    await refresh();
    setTimeout(refresh, 1500); // by then the first health check is usually done
  } catch (err) {
    $('editor-error').textContent = err.message;
  } finally {
    $('editor-save').disabled = false;
  }
});

$('add').addEventListener('click', () => openEditor(null));
$('add-first').addEventListener('click', () => openEditor(null));

// ---- logs ----

function size(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}
const duration = (ms) => (ms < 10000 ? `${ms} ms` : `${Math.round(ms / 1000)} s`);

async function openLogs(a) {
  logsFor = a;
  $('logs-title').textContent = `Access log of ${a.name}`;
  await loadLogs();
}

async function loadLogs() {
  let entries;
  try { entries = await api('GET', `/apps/${logsFor.id}/logs?limit=200`); } catch (e) { toast(e.message); return; }
  $('logs-empty').hidden = entries.length > 0;
  $('logs-empty').textContent = logsFor.access_log ? 'No requests yet.' : 'The access log is turned off for this app.';
  $('logs-table').hidden = entries.length === 0;
  $('logs-table').tBodies[0].replaceChildren(...entries.map((l) => el('tr', {},
    el('td', { textContent: new Date(l.time).toLocaleString() }),
    el('td', { textContent: l.status, className: l.status >= 400 || l.target_status >= 400 ? 'bad' : '' }),
    el('td', { textContent: `${l.method} ${l.path}`, className: 'path' }),
    el('td', { textContent: l.note || '', className: l.note ? 'details' : '' }),
    el('td', { textContent: size(l.bytes), className: 'num' }),
    el('td', { textContent: duration(l.duration_ms), className: 'num' }),
    el('td', { textContent: l.ip }))));
  if (!$('logs').open) $('logs').showModal();
}
$('logs-refresh').addEventListener('click', (e) => run(e.target, loadLogs));

// ---- import ----

$('import-open').addEventListener('click', () => {
  $('import-form').reset();
  $('import-error').textContent = '';
  $('import').showModal();
});

$('import-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const button = e.target.querySelector('[type=submit]');
  const mode = e.target.elements['import-mode'].value;
  button.disabled = true;
  try {
    let data;
    try { data = JSON.parse(await $('import-file').files[0].text()); } catch { throw new Error('This file is not valid JSON.'); }
    const { imported } = await api('POST', `/import?mode=${mode}`, data);
    $('import').close();
    toast(`${imported} ${imported === 1 ? 'app' : 'apps'} imported.`);
    await refresh();
  } catch (err) {
    $('import-error').textContent = err.message;
  } finally {
    button.disabled = false;
  }
});

// ---- shared ----

document.querySelectorAll('[data-close]').forEach((b) => b.addEventListener('click', () => b.closest('dialog').close()));

function labelTheme() { $('theme').textContent = isDark() ? 'Light mode' : 'Dark mode'; }
const isDark = () => (document.documentElement.dataset.theme ?? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')) === 'dark';
$('theme').addEventListener('click', () => {
  const theme = isDark() ? 'light' : 'dark';
  document.documentElement.dataset.theme = theme;
  localStorage.setItem('theme', theme);
  labelTheme();
});
labelTheme();

setInterval(() => { if (me && !document.hidden && !document.querySelector('dialog[open]')) refresh(); }, 10000);

start().catch((e) => {
  showLogin();
  $('login-error').textContent = e.message;
});
