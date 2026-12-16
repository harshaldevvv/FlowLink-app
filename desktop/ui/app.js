'use strict';
// No framework. Device names and file names come off the network, so they are only ever set as text.
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);

let state = null;
let staged = [];
let toastTimer = 0;
let pendingUpdate = null;
let updatePhase = 'idle'; // 'idle' | 'downloading' | 'restarting' | 'error'
let updateProgressText = '';

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

function toast(text, isError = false) {
  const box = $('toast');
  box.textContent = text;
  box.className = isError ? 'toast error' : 'toast';
  box.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { box.hidden = true; }, isError ? 7000 : 3000);
}

/** Runs a command, keeping the button busy and showing any problem. */
async function run(button, command, args, done) {
  if (button) button.disabled = true;
  try {
    const result = await invoke(command, args);
    if (done) toast(typeof done === 'function' ? done(result) : done);
    return { ok: true, result };
  } catch (error) {
    toast(String(error), true);
    return { ok: false };
  } finally {
    if (button) button.disabled = false;
  }
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const PLATFORMS = { windows: 'Windows', macos: 'Mac', linux: 'Linux', android: 'Android', ios: 'iPhone' };

let view = 'devices';
let step = null; // which first-run or paywall screen covers the app
const QUESTIONS = ['use_case', 'devices', 'network'];
// Screen ids shared with the Android app.
const SCREENS = { consent: 'onboarding_consent', use_case: 'onboarding_use', devices: 'onboarding_devices', network: 'onboarding_network', paywall: 'paywall' };

/** Analytics calls. Rust drops them all unless the user accepted; they never get in the way. */
const track = (command, args) => invoke(command, args).catch(() => {});
const currentScreen = () => (step === null ? view : SCREENS[step]);

function locked() {
  return ['new', 'expired', 'recheck'].includes(state.license.state);
}

function goto(next) {
  const changed = next !== step;
  step = next;
  $('gate').hidden = step === null;
  document.querySelector('aside').inert = step !== null;
  document.querySelector('main').inert = step !== null;
  for (const s of $('gate').children) s.hidden = s.dataset.step !== step;
  if (step === 'paywall') renderPaywall();
  if (!changed) return;
  track('track_screen', { screen: currentScreen() });
  if (step === 'paywall') track('track_paywall', { source: state.onboarded ? 'locked' : 'onboarding' });
  if (step !== null) document.querySelector(`#gate [data-step="${step}"] h1`).focus();
}

/** Picks the screen after anything that may change it, without losing the user's place. */
async function updateGate() {
  // The free trial starts by itself. If that fails the paywall stays, with its button to try again.
  if (state.license.state === 'new') {
    try { await invoke('start_trial'); state = await invoke('snapshot'); } catch {}
  }
  if (!state.onboarded) {
    if (!locked() && (step === 'paywall' || (step === null && state.analytics_consent !== null))) return finish();
    if (step === null) goto(state.analytics_consent === null ? 'consent' : 'paywall');
    else goto(step);
  } else if (state.analytics_consent === null) {
    goto('consent'); // the consent text changed
  } else {
    goto(locked() ? 'paywall' : null);
  }
}

async function finish() {
  await invoke('finish_onboarding');
  state.onboarded = true;
  await updateGate();
}

async function choose(on, source) {
  const { ok } = await run(null, 'set_analytics', { on, source });
  if (ok) state.analytics_consent = on;
  renderUsage();
  return ok;
}

async function answerConsent(on) {
  if (!await choose(on, 'onboarding')) return;
  if (state.onboarded) await updateGate();
  else goto(QUESTIONS[0]);
}

async function nextQuestion() {
  const group = document.querySelector(`[data-question="${step}"]`);
  const answer = [...group.querySelectorAll('[aria-pressed="true"]')].map((b) => b.dataset.answer);
  if (answer.length) track('track_answer', { question: step, answer });
  const next = QUESTIONS[QUESTIONS.indexOf(step) + 1];
  if (!next && !locked()) return finish();
  goto(next || 'paywall');
}

function setAuthError(prefix, text) {
  const box = $(`${prefix}-auth-error`);
  box.textContent = text;
  box.hidden = !text;
}

// Account box: one small screen machine per place it appears ("gate" and "license").
// modes: signin | signup | verify | forgot | reset | account. Passwords live only in the inputs, never in state.
const acctUi = {
  gate: { mode: 'signin', email: '', info: null, sessions: null, panel: '' },
  license: { mode: 'signin', email: '', info: null, sessions: null, panel: '' },
};

function acctField(label, id, props = {}) {
  return el('label', {}, label, el('input', { id, required: true, ...props }));
}

function acctRun(prefix, button, work) {
  return async () => {
    setAuthError(prefix, '');
    button.disabled = true;
    try {
      await work();
    } catch (error) {
      const text = String(error);
      if (text === 'email_unverified') {
        acctUi[prefix].mode = 'verify';
        renderAccountBox(prefix);
        setAuthError(prefix, 'Enter the 6-digit code we just emailed you to finish.');
      } else {
        setAuthError(prefix, text);
      }
    } finally {
      button.disabled = false;
    }
  };
}

async function acctSignedIn(prefix) {
  const ui = acctUi[prefix];
  ui.mode = 'signin';
  ui.panel = '';
  ui.info = null;
  ui.sessions = null;
  await refresh();
  if (!state.onboarded && state.license.state === 'licensed') await finish();
}

function acctForm(prefix, id, fields, submitLabel, work, extra = []) {
  const submit = el('button', { className: 'btn primary', textContent: submitLabel });
  const form = el('form', { id }, ...fields, el('div', { className: 'row wrap' }, submit, ...extra));
  form.onsubmit = (e) => { e.preventDefault(); acctRun(prefix, submit, () => work(form))(); };
  return form;
}

function acctLink(prefix, text, mode) {
  return el('button', {
    type: 'button',
    className: 'btn ghost',
    textContent: text,
    onclick: () => { acctUi[prefix].mode = mode; setAuthError(prefix, ''); renderAccountBox(prefix); },
  });
}

function acctTabs(prefix, mode) {
  return el('div', { className: 'row' },
    el('button', { type: 'button', className: mode === 'signin' ? 'btn primary' : 'btn', textContent: 'Sign in',
      onclick: () => { acctUi[prefix].mode = 'signin'; setAuthError(prefix, ''); renderAccountBox(prefix); } }),
    el('button', { type: 'button', className: mode === 'signup' ? 'btn primary' : 'btn', textContent: 'Create account',
      onclick: () => { acctUi[prefix].mode = 'signup'; setAuthError(prefix, ''); renderAccountBox(prefix); } }));
}

function acctGoogle(prefix) {
  const box = el('div', {});
  const button = el('button', { type: 'button', className: 'btn', textContent: 'Continue with Google' });
  const signIn = async (browser) => {
    setAuthError(prefix, 'Finish signing in in your browser, then come back here.');
    await invoke('account_google', { browser });
    await acctSignedIn(prefix);
  };
  const choice = (label, browser) => {
    const b = el('button', { type: 'button', className: 'btn', textContent: label });
    b.onclick = acctRun(prefix, b, () => signIn(browser));
    return b;
  };
  button.onclick = acctRun(prefix, button, async () => {
    const browsers = await invoke('list_browsers');
    if (browsers.length < 2) return signIn(null);
    const cancel = el('button', { type: 'button', className: 'link', textContent: 'Cancel' });
    cancel.onclick = () => box.replaceChildren(button);
    box.replaceChildren(
      el('p', { className: 'hint', textContent: 'Which browser has your Google account?' }),
      el('div', { className: 'row wrap' }, ...browsers.map((b) => choice(b.name, b.id)), choice('Default browser', null)),
      cancel);
  });
  box.append(button);
  return box;
}

function renderAccountBox(prefix) {
  const root = $(`${prefix}-account`);
  const ui = acctUi[prefix];
  const acct = state?.account || { signed_in: false };
  const keep = $(`${prefix}-auth-error`)?.textContent || '';
  const kids = [];
  if (acct.signed_in) {
    kids.push(...renderSignedIn(prefix, acct));
  } else {
    if (ui.mode === 'account') ui.mode = 'signin';
    kids.push(...renderSignedOut(prefix, ui));
  }
  kids.push(el('p', { id: `${prefix}-auth-error`, className: 'hint error', role: 'alert', hidden: true }));
  root.replaceChildren(...kids);
  if (keep && !acct.signed_in) setAuthError(prefix, keep);
}

function renderSignedOut(prefix, ui) {
  const v = (form, name) => form.elements[name].value;
  const emailInput = (value = ui.email) => acctField('Email', `${prefix}-email`, { type: 'email', name: 'email', autocomplete: 'email', placeholder: 'you@example.com', value });
  const passwordInput = (label, auto) => acctField(label, `${prefix}-password`, { type: 'password', name: 'password', autocomplete: auto, maxLength: 128 });
  const codeInput = acctField('6-digit code', `${prefix}-code`, { name: 'code', className: 'mono', inputMode: 'numeric', maxLength: 7, placeholder: '123456', autocomplete: 'one-time-code' });
  if (ui.mode === 'signup') {
    return [acctTabs(prefix, 'signup'),
      acctForm(prefix, `${prefix}-signup-form`, [emailInput(), passwordInput('Password (10 or more characters)', 'new-password')], 'Create account', async (f) => {
        ui.email = v(f, 'email').trim();
        await invoke('account_signup', { email: ui.email, password: v(f, 'password') });
        ui.mode = 'verify';
        renderAccountBox(prefix);
      }),
      acctGoogle(prefix)];
  }
  if (ui.mode === 'verify') {
    return [el('p', { className: 'hint', textContent: `Enter the 6-digit code sent to ${ui.email}.` }),
      acctForm(prefix, `${prefix}-verify-form`, [codeInput], 'Verify', async (f) => {
        await invoke('account_verify_email', { email: ui.email, code: v(f, 'code') });
        await acctSignedIn(prefix);
      }, [acctLink(prefix, 'Back', 'signin')])];
  }
  if (ui.mode === 'forgot') {
    return [el('p', { className: 'hint', textContent: 'We will email you a code to set a new password.' }),
      acctForm(prefix, `${prefix}-forgot-form`, [emailInput()], 'Send code', async (f) => {
        ui.email = v(f, 'email').trim();
        await invoke('account_forgot', { email: ui.email });
        ui.mode = 'reset';
        renderAccountBox(prefix);
      }, [acctLink(prefix, 'Back', 'signin')])];
  }
  if (ui.mode === 'reset') {
    return [el('p', { className: 'hint', textContent: `If ${ui.email} has an account, a code is on its way. Enter it with a new password.` }),
      acctForm(prefix, `${prefix}-reset-form`, [codeInput, passwordInput('New password (10 or more characters)', 'new-password')], 'Set new password', async (f) => {
        await invoke('account_reset', { email: ui.email, code: v(f, 'code'), newPassword: v(f, 'password') });
        ui.mode = 'signin';
        renderAccountBox(prefix);
        setAuthError(prefix, 'Password changed. Sign in with your new password.');
      }, [acctLink(prefix, 'Back', 'signin')])];
  }
  return [acctTabs(prefix, 'signin'),
    acctForm(prefix, `${prefix}-signin-form`, [emailInput(), passwordInput('Password', 'current-password')], 'Sign in', async (f) => {
      ui.email = v(f, 'email').trim();
      await invoke('account_login', { email: ui.email, password: v(f, 'password') });
      await acctSignedIn(prefix);
    }, [acctLink(prefix, 'Forgot password?', 'forgot')]),
    acctGoogle(prefix)];
}

function renderSignedIn(prefix, acct) {
  const ui = acctUi[prefix];
  const out = [el('p', { textContent: `Signed in as ${acct.email || ''}` })];
  const simple = (text, cls, work) => {
    const b = el('button', { type: 'button', className: cls, textContent: text });
    b.onclick = acctRun(prefix, b, work);
    return b;
  };
  const togglePanel = (name, text) => el('button', {
    type: 'button', className: 'btn', textContent: text,
    onclick: async () => {
      ui.panel = ui.panel === name ? '' : name;
      renderAccountBox(prefix);
      if (ui.panel === 'devices') await loadDevices(prefix);
      if (ui.panel === 'password' || ui.panel === 'delete') await loadInfo(prefix);
    },
  });
  out.push(el('div', { className: 'row wrap' },
    simple('Sign out', 'btn', async () => { await invoke('account_sign_out'); await acctSignedIn(prefix); }),
    togglePanel('devices', 'Devices'),
    togglePanel('password', 'Change password'),
    simple('Sign out everywhere', 'btn', async () => {
      await invoke('account_sign_out_all');
      await acctSignedIn(prefix);
    }),
    togglePanel('delete', 'Delete account')));
  if (ui.panel === 'devices') out.push(renderDevices(prefix));
  if (ui.panel === 'password') out.push(renderPasswordPanel(prefix));
  if (ui.panel === 'delete') out.push(renderDeletePanel(prefix));
  return out;
}

async function loadInfo(prefix) {
  const ui = acctUi[prefix];
  if (ui.info) return;
  try {
    ui.info = await invoke('account_info');
  } catch (error) {
    setAuthError(prefix, String(error));
    return;
  }
  renderAccountBox(prefix);
}

async function loadDevices(prefix) {
  const ui = acctUi[prefix];
  try {
    ui.sessions = await invoke('account_sessions');
  } catch (error) {
    ui.sessions = [];
    await refresh();
    setAuthError(prefix, String(error));
    return;
  }
  renderAccountBox(prefix);
}

function renderDevices(prefix) {
  const ui = acctUi[prefix];
  if (!ui.sessions) return el('p', { className: 'hint', textContent: 'Loading devices...' });
  const when = (ms) => (ms ? new Date(ms).toLocaleDateString() : 'unknown');
  const rows = ui.sessions.map((s) => {
    const label = el('span', { textContent: `${s.device}${s.current ? ' (this device)' : ''} - last used ${when(s.last_seen)}` });
    if (s.current) return el('div', { className: 'row' }, label);
    const b = el('button', { type: 'button', className: 'btn ghost', textContent: 'Sign out' });
    b.onclick = acctRun(prefix, b, async () => { await invoke('account_revoke', { id: s.id }); await loadDevices(prefix); });
    return el('div', { className: 'row wrap' }, label, b);
  });
  return el('div', {}, ...rows);
}

function renderPasswordPanel(prefix) {
  const ui = acctUi[prefix];
  if (!ui.info) return el('p', { className: 'hint', textContent: 'Loading...' });
  if (!ui.info.has_password) {
    return acctForm(prefix, `${prefix}-set-form`, [
      el('p', { className: 'hint', textContent: 'This account signs in with Google. You can add a password here within 10 minutes of signing in; otherwise sign out and back in with Google first.' }),
      acctField('New password (10 or more characters)', `${prefix}-setpw`, { type: 'password', name: 'new', autocomplete: 'new-password', maxLength: 128 }),
    ], 'Set password', async (f) => {
      await invoke('account_change_password', { current: '', newPassword: f.elements.new.value });
      ui.panel = '';
      ui.info = null;
      renderAccountBox(prefix);
      setAuthError(prefix, 'Password set. Your other devices were signed out.');
    });
  }
  return acctForm(prefix, `${prefix}-change-form`, [
    acctField('Current password', `${prefix}-cur`, { type: 'password', name: 'cur', autocomplete: 'current-password', maxLength: 128 }),
    acctField('New password (10 or more characters)', `${prefix}-new`, { type: 'password', name: 'new', autocomplete: 'new-password', maxLength: 128 }),
  ], 'Change password', async (f) => {
    await invoke('account_change_password', { current: f.elements.cur.value, newPassword: f.elements.new.value });
    ui.panel = '';
    renderAccountBox(prefix);
    setAuthError(prefix, 'Password changed. Your other devices were signed out.');
  });
}

function renderDeletePanel(prefix) {
  const ui = acctUi[prefix];
  if (!ui.info) return el('p', { className: 'hint', textContent: 'Loading...' });
  if (!ui.info.has_password) {
    const send = el('button', { type: 'button', className: 'btn ghost', textContent: 'Email me a code' });
    send.onclick = acctRun(prefix, send, async () => {
      await invoke('account_delete_code');
      setAuthError(prefix, 'Code sent. Check your email.');
    });
    const form = acctForm(prefix, `${prefix}-delete-code-form`, [
      el('p', { className: 'hint', textContent: 'This account has no password. We email a 6-digit code to confirm deleting it, its license links and all sign-ins.' }),
      acctField('6-digit code', `${prefix}-delcode`, { type: 'text', name: 'code', autocomplete: 'one-time-code', inputMode: 'numeric', maxLength: 10 }),
    ], 'Delete account', async (f) => {
      await invoke('account_delete_with_code', { code: f.elements.code.value });
      await acctSignedIn(prefix);
    });
    return el('div', {}, send, form);
  }
  return acctForm(prefix, `${prefix}-delete-form`, [
    el('p', { className: 'hint', textContent: 'This deletes your account, its license links and all sign-ins. Your key-activated license stays on this device.' }),
    acctField('Password', `${prefix}-del`, { type: 'password', name: 'pw', autocomplete: 'current-password', maxLength: 128 }),
  ], 'Delete account', async (f) => {
    await invoke('account_delete', { password: f.elements.pw.value });
    await acctSignedIn(prefix);
  });
}

/** Rebuilds only when sign-in state changed, so a background refresh never wipes what the user is typing. */
function syncAccountBox(prefix) {
  const acct = state?.account || { signed_in: false };
  const sig = `${Boolean(acct.signed_in)}|${acct.email || ''}`;
  if (acctUi[prefix].sig === sig && $(`${prefix}-account`).hasChildNodes()) return;
  acctUi[prefix].sig = sig;
  acctUi[prefix].info = null;
  acctUi[prefix].sessions = null;
  acctUi[prefix].panel = '';
  renderAccountBox(prefix);
}

function renderPaywall() {
  const l = state.license;
  const recheck = l.state === 'recheck';
  const over = l.state === 'expired' || recheck;
  $('paywall-title').textContent = recheck ? 'Confirm your license' : over ? 'Your free trial has ended' : 'Try FlowLink free for 14 days';
  $('paywall-text').textContent = recheck
    ? 'Connect to the internet so FlowLink can confirm your license. It unlocks by itself, or you can enter your key again.'
    : over
      ? 'FlowLink is locked until you sign in with a Lifetime account or buy a license. Your files and settings are still here.'
      : 'No card needed. Your connected devices share the same 14 days. You can also buy now, or enter a license key.';
  $('start-trial').hidden = l.state !== 'new';
  $('start-trial').textContent = l.state === 'trial' ? `Continue free trial (${plural(l.days_left, 'day')} left)` : 'Start free trial (no card)';
  syncAccountBox('gate');
}

function renderUsage() {
  for (const box of document.querySelectorAll('.usage')) box.checked = state.analytics_consent === true;
}

async function activateKey(button, input) {
  const { ok } = await run(button, 'activate', { key: input.value }, 'Activated. Thank you!');
  if (!ok) return;
  input.value = '';
  await refresh();
  if (!state.onboarded) await finish();
}

function show(next) {
  if (next !== view) track('track_screen', { screen: next });
  view = next;
  for (const s of document.querySelectorAll('main > section')) s.hidden = s.id !== `view-${view}`;
  for (const b of document.querySelectorAll('nav button')) {
    if (b.dataset.view === view) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  }
  document.querySelector('main').scrollTop = 0;
}

function renderPeers() {
  const peers = [...state.peers].sort((a, b) => b.online - a.online || a.name.localeCompare(b.name));
  const hasKey = state.options.sync_key !== '';
  $('no-peers').hidden = !hasKey || peers.length > 0;
  $('clip-all').disabled = !peers.some((p) => p.online);

  $('peers').replaceChildren(...peers.map((p) => {
    const clip = el('button', { className: 'btn small', textContent: 'Send clipboard', disabled: !p.online });
    clip.dataset.track = 'peer_send_clipboard';
    clip.onclick = () => run(clip, 'send_clip', { peer: p.id }, `Clipboard sent to ${p.name}`);
    const files = el('button', { className: 'btn small', textContent: 'Send files', disabled: !p.online });
    files.dataset.track = 'peer_send_files';
    files.onclick = async () => {
      const { ok, result } = await run(files, 'pick', { folder: false });
      if (ok && result.length) await sendTo(files, p, result);
    };
    const forget = el('button', { className: 'btn small ghost', textContent: 'Forget' });
    forget.dataset.track = 'peer_forget';
    forget.setAttribute('aria-label', `Forget ${p.name}`);
    forget.onclick = () => run(forget, 'forget', { id: p.id });
    return el('li', { className: p.online ? 'card peer' : 'card peer offline' },
      el('div', { className: 'top' },
        el('span', { className: p.online ? 'dot on' : 'dot' }),
        el('h2', { textContent: p.name, title: p.name })),
      el('p', { className: 'hint', textContent: `${PLATFORMS[p.platform] || p.platform} · ${p.online ? 'Online' : 'Offline'} · ${p.ip}` }),
      el('div', { className: 'row wrap' }, clip, files, forget));
  }));
  renderTargets();
}

async function sendTo(button, peer, paths) {
  const { ok } = await run(button, 'send_files', { peer: peer.id, paths }, (n) => `Sent ${plural(n, 'file')} to ${peer.name}`);
  return ok;
}

function renderStaged() {
  $('staged').replaceChildren(...staged.map((path) => el('li', {}, el('span', { className: 'text', textContent: path }))));
  renderTargets();
}

function renderTargets() {
  $('targets').hidden = staged.length === 0;
  const online = state.peers.filter((p) => p.online);
  const buttons = online.map((p) => {
    const b = el('button', { className: 'btn primary', textContent: p.name });
    b.dataset.track = 'send_staged';
    b.onclick = async () => {
      if (await sendTo(b, p, staged)) await clearStaged();
    };
    return b;
  });
  $('target-buttons').replaceChildren(...(buttons.length ? buttons : [el('p', { className: 'hint', textContent: 'No devices online right now.' })]));
}

async function addStaged(paths) {
  staged = [...new Set([...staged, ...paths])];
  renderStaged();
}

async function clearStaged() {
  staged = [];
  await invoke('clear_staged');
  renderStaged();
}

function historyRow(entry) {
  const when = new Date(entry.ts);
  const today = when.toDateString() === new Date().toDateString();
  const time = el('time', { textContent: today ? when.toLocaleTimeString([], { timeStyle: 'short' }) : when.toLocaleDateString([], { day: 'numeric', month: 'short' }), title: when.toLocaleString() });
  const row = el('li', { className: entry.kind }, el('span', { className: 'text', textContent: entry.text }));
  if (entry.path) {
    const open = el('button', { className: 'btn small ghost', textContent: 'Show' });
    open.onclick = () => run(open, 'reveal', { path: entry.path });
    row.append(open);
  }
  row.append(time);
  return row;
}

function renderHistory() {
  $('history').replaceChildren(...state.history.map(historyRow));
  $('no-history').hidden = state.history.length > 0;
}

function renderLicense() {
  const l = state.license;
  const title = { licensed: 'Licensed', trial: `Free trial: ${plural(l.days_left, 'day')} left`, expired: 'Your free trial has ended', recheck: 'Confirm your license', new: 'Not activated' }[l.state];
  const licensedText = l.source === 'account'
    ? 'Thank you. This device is unlocked with your FlowLink account.'
    : `Thank you. This device is activated with ${l.plan === 'remote' ? 'a FlowLink Remote subscription' : 'a lifetime license'}, key ${l.key_hint}.`;
  const text = {
    licensed: licensedText,
    trial: 'Everything on this computer works during the trial. A one-time Lifetime license keeps it that way.',
    expired: 'Sign in or enter a license key to use FlowLink again. Your files and history stay where they are.',
    recheck: 'Connect to the internet so FlowLink can confirm your license. Your files and history stay where they are.',
    new: 'Start your free trial, sign in, or enter a license key.',
  }[l.state];
  $('license-title').textContent = title;
  $('license-text').textContent = text;
  const licensed = l.state === 'licensed';
  $('license-plan-lifetime').hidden = licensed;
  $('license-plan-remote').hidden = (licensed && l.plan === 'remote') || Boolean(state.account?.remote);
  $('license-buy-row').hidden = $('license-plan-lifetime').hidden && $('license-plan-remote').hidden;
  // Both plans are always shown; Remote can only be bought once it is on sale.
  for (const id of ['buy-remote', 'subscribe']) {
    $(id).disabled = !state.remote_ui;
    $(id).textContent = state.remote_ui ? 'Get Remote' : 'Coming soon';
  }
  $('remove-license').hidden = !(l.state === 'licensed' && l.source === 'key');
  // Also when locked: that is when someone may need to fix a payment.
  $('manage-plan').hidden = licensed && l.plan !== 'remote';
  $('refund-plan').hidden = !(licensed && l.plan === 'lifetime');
  $('plan').textContent = l.state === 'trial' ? `Trial · ${plural(l.days_left, 'day')} left` : title;
  $('plan').className = l.state === 'expired' || l.state === 'recheck' ? 'plan expired' : 'plan';
  syncAccountBox('license');
}

function renderBanner(heldFrom) {
  const banner = $('banner');
  const action = $('banner-action');
  if (heldFrom) {
    banner.hidden = false;
    $('banner-text').textContent = `Clipboard from ${heldFrom} is waiting.`;
    action.textContent = 'Copy it';
    action.onclick = async () => { await run(action, 'copy_held'); banner.hidden = true; };
  } else {
    banner.hidden = true;
  }
}

function renderUpdateBanner() {
  const banner = $('update-banner');
  if ((state && !state.updater) || !pendingUpdate) {
    banner.hidden = true;
    return;
  }
  banner.hidden = false;
  banner.className = updatePhase === 'error' ? 'banner error' : 'banner';
  const actions = $('update-banner-actions');
  const primary = $('update-now');
  const later = $('update-later');
  primary.textContent = pendingUpdate.kind === 'manual' ? 'Download' : 'Update now';

  if (updatePhase === 'downloading') {
    $('update-banner-text').textContent = updateProgressText || 'Downloading...';
    actions.hidden = true;
    primary.disabled = true;
    later.disabled = true;
  } else if (updatePhase === 'restarting') {
    $('update-banner-text').textContent = 'Restarting...';
    actions.hidden = true;
    primary.disabled = true;
    later.disabled = true;
  } else if (updatePhase === 'error') {
    $('update-banner-text').textContent = 'Update failed, you can keep using FlowLink. Try again later.';
    actions.hidden = false;
    primary.disabled = false;
    later.disabled = false;
  } else {
    $('update-banner-text').textContent = `FlowLink ${pendingUpdate.version} is available`;
    actions.hidden = false;
    primary.disabled = false;
    later.disabled = false;
  }
}

async function loadUpdateState() {
  if (state && !state.updater) {
    pendingUpdate = null;
    renderUpdateBanner();
    return;
  }
  if (updatePhase === 'downloading' || updatePhase === 'restarting') return;
  const current = await invoke('get_update_state');
  if (updatePhase === 'error' && current) {
    pendingUpdate = current;
  } else {
    pendingUpdate = current;
    updatePhase = 'idle';
  }
  renderUpdateBanner();
}

function renderSettings() {
  const o = state.options;
  if (document.activeElement !== $('device-name')) $('device-name').value = o.device_name;
  if (document.activeElement !== $('sync-key')) $('sync-key').value = o.sync_key;
  $('download-folder').value = o.download_folder;
  $('pair').hidden = !o.sync_key;
  for (const box of document.querySelectorAll('[data-option]')) box.checked = o[box.dataset.option];
  $('menu-option').hidden = !state.file_menu;
  $('firewall-row').hidden = state.platform !== 'windows';
  $('updates-card').hidden = !state.updater;
  $('updates-version').textContent = state.version;
  $('version').textContent = state.version;
  $('long-key').hidden = state.long_key;
  renderRemote(state.relay_status);
}

function renderRemote(status) {
  const acct = state?.account || { signed_in: false, remote: false };
  $('remote-sign-in').hidden = acct.signed_in;
  $('remote-get').hidden = !acct.signed_in || acct.remote;
  if (!acct.signed_in) {
    $('remote-status').textContent = 'Sign in to use Remote';
    return;
  }
  if (!acct.remote) {
    $('remote-status').textContent = status || 'This account has no Remote subscription';
    return;
  }
  const words = { connected: 'Connected.', connecting: 'Connecting…' };
  $('remote-status').textContent = words[status] ?? status;
}

async function refresh() {
  state = await invoke('snapshot');
  if (state.options.sync_key === '' && !makingKey) {
    makingKey = true; // first run: make the key by itself, nobody types one
    try { await invoke('set_key', { key: await invoke('new_key') }); state = await invoke('snapshot'); } catch {} finally { makingKey = false; }
  }
  staged = [...new Set([...staged, ...state.staged])];
  tutorialInit();
  renderPeers();
  renderStaged();
  renderHistory();
  renderSettings();
  renderLicense();
  renderBanner(state.held_from);
  await loadUpdateState();
  renderUsage();
  for (const e of document.querySelectorAll('.remote-only')) e.hidden = !state.remote_ui;
  await updateGate();
}

let makingKey = false;
let tutorialInit = () => {};
let tutorialDone = false;

async function saveKey(button, key) {
  const { ok } = await run(button, 'set_key', { key }, 'Sync key saved');
  if (ok) await refresh();
}

function wire() {
  for (const b of document.querySelectorAll('[data-view]')) b.onclick = () => show(b.dataset.view);

  // Taps, named only by ids written in this app (never by what a button or field says).
  document.addEventListener('click', (e) => {
    const t = e.target.closest('button, input[type="checkbox"]');
    if (!t) return;
    const d = t.dataset;
    const name = d.track || t.id || (d.view && `nav_${d.view}`) || (d.answer && `answer_${d.answer}`)
      || (d.option && `toggle_${d.option}`) || (t.classList.contains('next') && 'continue')
      || (t.classList.contains('privacy-link') && 'privacy');
    if (name) track('track_click', { element: name.replaceAll('-', '_'), screen: currentScreen() });
  }, true);

  $('consent-yes').onclick = () => answerConsent(true);
  $('consent-no').onclick = () => answerConsent(false);
  for (const group of document.querySelectorAll('[data-question]')) {
    for (const b of group.querySelectorAll('[data-answer]')) {
      b.onclick = () => {
        const on = b.getAttribute('aria-pressed') !== 'true';
        if (!('multi' in group.dataset)) {
          for (const other of group.querySelectorAll('[data-answer]')) other.setAttribute('aria-pressed', 'false');
        }
        b.setAttribute('aria-pressed', String(on));
      };
    }
  }
  for (const b of document.querySelectorAll('#gate .next')) b.onclick = nextQuestion;
  $('start-trial').onclick = async () => {
    if (state.license.state !== 'trial') {
      const { ok } = await run($('start-trial'), 'start_trial');
      if (!ok) return;
    }
    await finish();
    await refresh();
  };
  $('buy-lifetime').onclick = () => invoke('open_page', { page: 'buy_lifetime' });
  for (const id of ['subscribe', 'buy-remote', 'remote-get']) $(id).onclick = () => invoke('open_page', { page: 'buy_remote' });
  $('gate-form').onsubmit = (e) => { e.preventDefault(); activateKey($('gate-activate'), $('gate-key')); };
  for (const box of document.querySelectorAll('.usage')) {
    box.onchange = () => choose(box.checked, state.onboarded ? 'settings' : 'onboarding');
  }
  for (const b of document.querySelectorAll('.privacy-link')) b.onclick = () => invoke('open_page', { page: 'privacy' });

  let pairTimer;
  const hidePair = () => {
    clearTimeout(pairTimer);
    $('pair-img').removeAttribute('src');
    $('pair-code').hidden = true;
    $('pair-show').hidden = false;
  };
  $('pair-hide').onclick = hidePair;
  $('pair-show').onclick = async (e) => {
    const { ok, result } = await run(e.currentTarget, 'pair_qr');
    if (!ok) return;
    $('pair-img').src = 'data:image/svg+xml,' + encodeURIComponent(result);
    $('pair-code').hidden = false;
    $('pair-show').hidden = true;
    pairTimer = setTimeout(hidePair, 120000);
  };
  $('add-form').onsubmit = async (e) => {
    e.preventDefault();
    const { ok } = await run(e.submitter, 'add_address', { address: $('add-ip').value }, 'Device added');
    if (ok) $('add-ip').value = '';
  };
  // Setup video: plays by itself on first run, then folds into a button.
  const video = $('tutorial-video');
  const setTutorial = (open) => {
    $('tutorial').hidden = !open;
    $('tutorial-show').hidden = open;
    if (open) {
      if (!video.getAttribute('src')) video.src = `https://flowlink.harshal.dev/tutorial/${state.platform}.mp4`;
    } else {
      video.pause();
    }
  };
  const closeTutorial = () => { localStorage.setItem('tutorial_seen', '1'); setTutorial(false); };
  $('tutorial-hide').onclick = closeTutorial;
  video.onended = closeTutorial;
  video.onerror = () => { $('tutorial').hidden = true; $('tutorial-show').hidden = true; };
  $('tutorial-show').onclick = () => setTutorial(true);
  tutorialInit = () => { if (!tutorialDone) { tutorialDone = true; setTutorial(!localStorage.getItem('tutorial_seen')); } };
  $('clip-all').onclick = (e) => run(e.currentTarget, 'send_clip', { peer: null }, (n) => `Clipboard sent to ${plural(n, 'device')}`);

  for (const [id, folder] of [['pick-files', false], ['pick-folder', true]]) {
    $(id).onclick = async () => {
      const { ok, result } = await run($(id), 'pick', { folder });
      if (ok) await addStaged(result);
    };
  }
  $('clear-staged').onclick = clearStaged;

  $('open-downloads').onclick = () => invoke('open_downloads');
  $('clear-history').onclick = async () => { await invoke('clear_history'); state.history = []; renderHistory(); };

  $('device-name').onchange = () => run(null, 'change', { option: { name: 'device_name', value: $('device-name').value } }, 'Name saved');
  $('show-key').onclick = () => {
    const hidden = $('sync-key').type === 'password';
    $('sync-key').type = hidden ? 'text' : 'password';
    $('show-key').textContent = hidden ? 'Hide' : 'Show';
    $('show-key').setAttribute('aria-pressed', String(hidden));
  };
  $('save-key').onclick = (e) => saveKey(e.currentTarget, $('sync-key').value);
  $('long-key').onclick = async () => {
    if (state.options.sync_key === '') {
      await saveKey($('long-key'), await invoke('new_long_key'));
    } else {
      $('long-key-confirm').hidden = false;
    }
  };
  $('long-key-no').onclick = () => { $('long-key-confirm').hidden = true; };
  $('long-key-yes').onclick = async (e) => {
    await saveKey(e.currentTarget, await invoke('new_long_key'));
    $('long-key-confirm').hidden = true;
  };
  for (const box of document.querySelectorAll('[data-option]')) {
    box.onchange = async () => {
      const { ok } = await run(box, 'change', { option: { name: box.dataset.option, value: box.checked } });
      if (!ok) box.checked = !box.checked;
      else state.options[box.dataset.option] = box.checked;
    };
  }
  // Dark mode follows the system until the switch is touched (tokens.css reads data-theme).
  const systemDark = matchMedia('(prefers-color-scheme: dark)');
  const showTheme = () => {
    const saved = localStorage.getItem('theme');
    $('dark-mode').checked = saved ? saved === 'dark' : systemDark.matches;
    if (!saved) return;
    document.documentElement.dataset.theme = saved;
    // The window's title bar too.
    invoke('plugin:window|set_theme', { label: 'main', value: saved }).catch(() => {});
  };
  $('dark-mode').onchange = (e) => {
    localStorage.setItem('theme', e.currentTarget.checked ? 'dark' : 'light');
    showTheme();
  };
  systemDark.onchange = showTheme;
  showTheme();
  $('choose-folder').onclick = async () => {
    const { ok, result } = await run($('choose-folder'), 'choose_download_folder');
    if (ok && result) { state.options.download_folder = result; renderSettings(); }
  };
  $('firewall').onclick = (e) => run(e.currentTarget, 'fix_firewall', {}, 'Firewall rule requested');
  $('privacy').onclick = () => invoke('open_page', { page: 'privacy' });
  $('author').onclick = () => invoke('open_page', { page: 'author' });

  $('update-now').onclick = async () => {
    if (!pendingUpdate) return;
    if (pendingUpdate.kind === 'manual') {
      await run($('update-now'), 'open_download_page');
      return;
    }
    updatePhase = 'downloading';
    updateProgressText = 'Downloading... 0%';
    renderUpdateBanner();
    try {
      await invoke('install_update');
      updatePhase = 'restarting';
      renderUpdateBanner();
    } catch {
      updatePhase = 'error';
      renderUpdateBanner();
    }
  };
  $('update-later').onclick = async () => {
    await invoke('snooze_update', { hours: 24 }).catch(() => {});
    pendingUpdate = null;
    updatePhase = 'idle';
    renderUpdateBanner();
  };
  $('check-updates').onclick = async () => {
    const button = $('check-updates');
    const status = $('update-status');
    button.disabled = true;
    status.hidden = false;
    status.className = 'hint';
    status.textContent = 'Checking for updates…';
    try {
      const info = await invoke('check_for_update', { manual: true });
      if (info) {
        pendingUpdate = info;
        updatePhase = 'idle';
        renderUpdateBanner();
        status.textContent = `FlowLink ${info.version} is available`;
        document.querySelector('main').scrollTop = 0;
      } else {
        pendingUpdate = null;
        updatePhase = 'idle';
        renderUpdateBanner();
        status.textContent = "You're up to date.";
      }
    } catch (error) {
      status.className = 'hint error';
      status.textContent = String(error);
    } finally {
      button.disabled = false;
    }
  };

  $('buy').onclick = () => invoke('open_page', { page: 'buy' });
  $('license-form').onsubmit = (e) => { e.preventDefault(); activateKey($('activate'), $('license-key')); };
  $('manage-plan').onclick = () => invoke('open_page', { page: 'manage' });
  $('refund-plan').onclick = () => invoke('open_page', { page: 'refund' });
  $('remove-license').onclick = async () => {
    const { ok } = await run($('remove-license'), 'remove_license', undefined, 'License removed from this device.');
    if (ok) await refresh();
  };

  listen('peers', (e) => { state.peers = e.payload; renderPeers(); });
  listen('relay', (e) => { state.relay_status = e.payload; renderRemote(e.payload); });
  listen('account', () => refresh().catch(() => {}));
  listen('history', (e) => {
    state.history = [e.payload, ...state.history].slice(0, 200);
    renderHistory();
  });
  listen('progress', (e) => {
    const p = e.payload;
    $('progress').hidden = p.finished;
    $('progress-label').textContent = p.label;
    $('progress-bar').value = p.total ? p.done / p.total : 0;
  });
  listen('held', (e) => renderBanner(e.payload));
  listen('update-available', (e) => {
    pendingUpdate = e.payload;
    if (updatePhase !== 'downloading' && updatePhase !== 'restarting') {
      updatePhase = 'idle';
      renderUpdateBanner();
    }
  });
  listen('update-progress', (e) => {
    if (updatePhase !== 'downloading') return;
    const { downloaded = 0, total = 0 } = e.payload || {};
    if (total > 0 && downloaded >= total) {
      updatePhase = 'restarting';
    } else if (total > 0) {
      const pct = Math.min(99, Math.round((downloaded / total) * 100));
      updateProgressText = `Downloading... ${pct}%`;
    } else {
      updateProgressText = 'Downloading...';
    }
    renderUpdateBanner();
  });
  listen('staged', async () => { await refresh(); show('send'); });

  listen('tauri://drag-enter', () => $('drop').classList.add('over'));
  listen('tauri://drag-leave', () => $('drop').classList.remove('over'));
  listen('tauri://drag-drop', (e) => {
    $('drop').classList.remove('over');
    if (e.payload.paths?.length) { addStaged(e.payload.paths); show('send'); }
  });
  // The trial countdown only needs checking when someone comes back to the window.
  window.addEventListener('focus', () => refresh().catch(() => {}));
}

wire();
refresh()
  .then(() => {
    if (staged.length) show('send');
    else if (step === null) track('track_screen', { screen: view });
  })
  .catch((e) => toast(String(e), true));
