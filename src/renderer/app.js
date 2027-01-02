/* ═══════════════════════════════════════════════
   Nutcracker — Renderer App Logic (HTTP API mode)
   ═══════════════════════════════════════════════ */
'use strict';

const API_BASE = '';  // same origin

// ─── Dual Tauri & HTTP Bridge ────────────────────────────────────────────────
const api = {
  async post(path, body = {}) {
    const res = await fetch(API_BASE + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    return res.json();
  },
  async get(path) {
    const res = await fetch(API_BASE + path);
    return res.json();
  },
};

function getTauriInvoke() {
  if (typeof window !== 'undefined') {
    if (window.__TAURI__?.core?.invoke) return window.__TAURI__.core.invoke;
    if (window.__TAURI__?.invoke) return window.__TAURI__.invoke;
    if (window.__TAURI_INTERNALS__?.invoke) return window.__TAURI_INTERNALS__.invoke;
  }
  return null;
}

const IS_TAURI = Boolean(getTauriInvoke());
const IDLE_LOCK_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 30 * 1000;
const IDLE_STORAGE_KEY = 'nutcracker.idleTimeoutMs';
// Mirrors MIN_PASSWORD_LEN in src-tauri/src/main.rs and src/server.py.
const MIN_PASSWORD_LEN = 10;
// Current on-disk vault format (src-tauri/src/crypto.rs); older files are
// offered an upgrade because their header is not authenticated.
const VAULT_FORMAT_LATEST = 3;

function errorMessage(e) {
  if (e == null) return 'Unknown error';
  if (typeof e === 'string') return e;
  if (typeof e === 'object') {
    return e.error || e.message || e.code || JSON.stringify(e);
  }
  return String(e);
}

const vault = {
  async exists() {
    const inv = getTauriInvoke();
    if (inv) {
      try {
        const exists = await inv('vault_exists');
        return { ok: true, exists: Boolean(exists) };
      } catch (e) {
        return { ok: false, error: errorMessage(e) };
      }
    }
    return api.post('/api/vault/exists');
  },
  async create(pw) {
    const inv = getTauriInvoke();
    if (inv) {
      try {
        await inv('create_vault', { password: pw });
        return { ok: true };
      } catch (e) {
        return { ok: false, error: errorMessage(e) };
      }
    }
    return api.post('/api/vault/create', { password: pw });
  },
  async unlock(pw) {
    const inv = getTauriInvoke();
    if (inv) {
      try {
        const data = await inv('unlock_vault', { password: pw });
        return { ok: true, data };
      } catch (e) {
        return { ok: false, error: errorMessage(e) };
      }
    }
    return api.post('/api/vault/unlock', { password: pw });
  },
  async save(pw, data) {
    const inv = getTauriInvoke();
    if (inv) {
      try {
        await inv('save_vault', { password: pw, data });
        return { ok: true };
      } catch (e) {
        return { ok: false, error: errorMessage(e) };
      }
    }
    return api.post('/api/vault/save', { password: pw, data });
  },
  async changePassword(oldPw, newPw) {
    const inv = getTauriInvoke();
    if (inv) {
      try {
        await inv('change_password', {
          oldPassword: oldPw,
          newPassword: newPw,
        });
        return { ok: true };
      } catch (e) {
        return { ok: false, error: errorMessage(e) };
      }
    }
    return api.post('/api/vault/change_password', { old_password: oldPw, new_password: newPw });
  },
  async export(pw, path, encrypted = false, passphrase = '') {
    const inv = getTauriInvoke();
    if (inv) {
      try {
        await inv('export_vault', {
          password: pw,
          path: path || null,
          encrypted: Boolean(encrypted),
          passphrase: passphrase || '',
        });
        return { ok: true };
      } catch (e) {
        return { ok: false, error: errorMessage(e) };
      }
    }
    return api.post('/api/vault/export', {
      password: pw,
      path,
      encrypted: Boolean(encrypted),
      passphrase: passphrase || '',
    });
  },
  async importFile(pw, payload, mode = 'merge', passphrase = '') {
    const inv = getTauriInvoke();
    if (inv) {
      try {
        const res = await inv('import_vault', {
          password: pw,
          payload,
          mode,
          passphrase: passphrase || '',
        });
        return { ok: true, ...res };
      } catch (e) {
        return { ok: false, error: errorMessage(e) };
      }
    }
    return api.post('/api/vault/import', {
      password: pw,
      payload,
      mode,
      passphrase: passphrase || '',
    });
  },
  async migrate(pw) {
    const inv = getTauriInvoke();
    if (inv) {
      try {
        const res = await inv('migrate_vault', { password: pw });
        return { ok: true, ...res };
      } catch (e) {
        return { ok: false, error: errorMessage(e) };
      }
    }
    return api.post('/api/vault/migrate', { password: pw });
  },
  // KDF ("argon2id" | "pbkdf2-sha256") and format version of the on-disk vault.
  async info() {
    const inv = getTauriInvoke();
    if (inv) {
      try {
        const [kdf, format] = await Promise.all([inv('vault_kdf'), inv('vault_format')]);
        return { ok: true, kdf, format };
      } catch (e) {
        return { ok: false, error: errorMessage(e) };
      }
    }
    const res = await api.get('/api/status').catch(() => null);
    if (res && typeof res.kdf === 'string') return { ok: true, kdf: res.kdf, format: res.format };
    return { ok: false, error: (res && res.error) || 'Unknown KDF' };
  },
  async getPath() {
    const inv = getTauriInvoke();
    if (inv) {
      try {
        return await inv('get_vault_path');
      } catch {
        return '—';
      }
    }
    const res = await api.get('/api/status').catch(() => ({}));
    return res.vault_path || '—';
  },
};

// ─── State ────────────────────────────────────────────────────────────────────
let masterPassword = null;
let vaultData = { entries: [] };
let activeView = '__all__';
let editingId = null;
let viewingId = null;
let selectionMode = false;
const selectedIds = new Set();
let deleteTarget = null; // { mode: 'single', id } | { mode: 'bulk', ids }
let autoCategoryValue = null;

// ─── Platform presets (category + icon badge + brand color) ──────────────────
const PLATFORM_PRESETS = [
  { name: 'Azure', match: ['azure'], category: 'Cloud', color: '#38bdf8', glyph: '◈' },
  { name: 'OpenAI', match: ['openai', 'chatgpt', 'gpt-'], category: 'AI', color: '#10a37f', glyph: '◎' },
  { name: 'Anthropic', match: ['anthropic', 'claude'], category: 'AI', color: '#d97757', glyph: '✦' },
  { name: 'Google', match: ['google', 'gemini', 'vertex'], category: 'AI', color: '#4285f4', glyph: 'G' },
  { name: 'Groq', match: ['groq'], category: 'AI', color: '#f55036', glyph: '⚡' },
  { name: 'Mistral', match: ['mistral'], category: 'AI', color: '#fa520f', glyph: 'M' },
  { name: 'Cohere', match: ['cohere'], category: 'AI', color: '#22d3ee', glyph: 'C' },
  { name: 'OpenRouter', match: ['openrouter'], category: 'AI', color: '#8b85ff', glyph: '⇄' },
  { name: 'Hugging Face', match: ['huggingface', 'hugging face', 'hf'], category: 'AI', color: '#fbbf24', glyph: 'H' },
  { name: 'DeepSeek', match: ['deepseek'], category: 'AI', color: '#4d6bfe', glyph: 'D' },
  { name: 'xAI', match: ['xai', 'grok'], category: 'AI', color: '#e5e7eb', glyph: 'X' },
  { name: 'Perplexity', match: ['perplexity'], category: 'AI', color: '#20b8cd', glyph: 'P' },
  { name: 'AWS', match: ['aws', 'amazon'], category: 'Cloud', color: '#ff9900', glyph: '☁' },
  { name: 'Cloudflare', match: ['cloudflare'], category: 'Cloud', color: '#f38020', glyph: '☁' },
  { name: 'DigitalOcean', match: ['digitalocean', 'digital ocean'], category: 'Cloud', color: '#38bdf8', glyph: 'DO' },
  { name: 'GitHub', match: ['github'], category: 'Dev', color: '#e5e7eb', glyph: 'GH' },
  { name: 'GitLab', match: ['gitlab'], category: 'Dev', color: '#fc6d26', glyph: 'GL' },
  { name: 'Vercel', match: ['vercel'], category: 'Dev', color: '#e5e7eb', glyph: '▲' },
  { name: 'Netlify', match: ['netlify'], category: 'Dev', color: '#2dd4bf', glyph: '◆' },
  { name: 'Stripe', match: ['stripe'], category: 'Payment', color: '#818cf8', glyph: 'S' },
  { name: 'PayPal', match: ['paypal'], category: 'Payment', color: '#38bdf8', glyph: 'P' },
  { name: 'Slack', match: ['slack'], category: 'Productivity', color: '#f472b6', glyph: '#' },
  { name: 'Notion', match: ['notion'], category: 'Productivity', color: '#e5e7eb', glyph: 'N' },
  { name: 'Linear', match: ['linear'], category: 'Productivity', color: '#818cf8', glyph: 'L' },
  { name: 'Supabase', match: ['supabase'], category: 'Database', color: '#3ecf8e', glyph: '⚡' },
  { name: 'Firebase', match: ['firebase'], category: 'Database', color: '#fbbf24', glyph: 'F' },
  { name: 'MongoDB', match: ['mongodb', 'mongo'], category: 'Database', color: '#4ade80', glyph: 'M' },
  { name: 'Twilio', match: ['twilio'], category: 'Communication', color: '#f87171', glyph: 'T' },
  { name: 'SendGrid', match: ['sendgrid'], category: 'Communication', color: '#60a5fa', glyph: 'SG' },
  { name: 'Resend', match: ['resend'], category: 'Communication', color: '#e5e7eb', glyph: 'R' },
];

const FALLBACK_COLORS = ['#6C63FF', '#10a37f', '#d97757', '#4285f4', '#f59e0b', '#ec4899', '#8b5cf6', '#06b6d4', '#22c55e'];

// ─── Helpers ──────────────────────────────────────────────────────────────────
function uuid() {
  return crypto.randomUUID();
}

function maskKey(val) {
  if (!val) return '—';
  if (val.length <= 8) return '••••••••';
  return val.slice(0, 4) + '•'.repeat(Math.min(val.length - 8, 20)) + val.slice(-4);
}

function matchPlatformPreset(name) {
  const tokens = name.split(/[^a-z0-9]+/);
  return PLATFORM_PRESETS.find(p => p.match.some(m => {
    if (name === m) return true;
    // Short aliases (e.g. "hf", "aws") must match a whole token so they do not
    // accidentally match unrelated platform names.
    if (m.length < 3) return tokens.includes(m);
    return name.includes(m);
  }));
}

function getPlatformPreset(platform) {
  const name = (platform || '').trim().toLowerCase();
  if (!name) return { name: '', category: '', color: '#6C63FF', glyph: '?' };
  const hit = matchPlatformPreset(name);
  if (hit) return hit;
  let hash = 0;
  for (const ch of name) hash = (hash * 31 + ch.codePointAt(0)) >>> 0;
  return {
    name: platform.trim(),
    category: '',
    color: FALLBACK_COLORS[hash % FALLBACK_COLORS.length],
    glyph: name[0].toUpperCase(),
  };
}

function platformBadgeHtml(platform) {
  const preset = getPlatformPreset(platform);
  const sizeClass = preset.glyph.length > 1 ? ' platform-icon-text' : '';
  return `<div class="platform-icon${sizeClass}" style="background:${preset.color}22;color:${preset.color}">${escHtml(preset.glyph)}</div>`;
}

function relativeTime(iso) {
  if (!iso) return '—';
  const diff = Date.now() - new Date(iso).getTime();
  if (!Number.isFinite(diff) || diff < 0) return formatDate(iso);
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(iso).toLocaleDateString();
}

function formatDate(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString();
}

function showToast(msg, type = '') {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast' + (type ? ' ' + type : '');
  el.classList.add('show');
  setTimeout(() => el.classList.remove('show'), 2800);
}

// ─── Password strength & generator ───────────────────────────────────────────
function renderStrengthMeter(meterEl, password) {
  if (!meterEl) return;
  const fill = meterEl.querySelector('.pw-strength-fill');
  const label = meterEl.querySelector('.pw-strength-label');
  const feedback = meterEl.querySelector('.pw-strength-feedback');
  if (!password) {
    meterEl.dataset.score = '0';
    fill.style.width = '0%';
    label.textContent = 'Password strength';
    feedback.textContent = '';
    return;
  }
  const result = PASSWORD_TOOLS.estimatePasswordStrength(password);
  meterEl.dataset.score = String(result.score);
  fill.style.width = `${(result.score + 1) * 20}%`;
  label.textContent = `${result.label} · ${result.entropyBits} bits`;
  feedback.textContent = result.feedback[0] || (result.score >= 3 ? 'Good to go' : '');
}

function fillGeneratedPassword(pwInputId, confirmInputId, meterEl) {
  const pw = PASSWORD_TOOLS.generatePassword(20);
  const pwInput = document.getElementById(pwInputId);
  const confirmInput = confirmInputId ? document.getElementById(confirmInputId) : null;
  pwInput.value = pw;
  pwInput.type = 'text';
  if (confirmInput) {
    confirmInput.value = pw;
    confirmInput.type = 'text';
  }
  renderStrengthMeter(meterEl, pw);
  return pw;
}

// ─── Idle lock & clipboard hygiene ───────────────────────────────────────────
let idleTimer = null;
let clipboardTimer = null;
let lastActivityAt = 0;

function getIdleTimeout() {
  const raw = localStorage.getItem(IDLE_STORAGE_KEY);
  if (raw === null) return IDLE_LOCK_MS;
  const value = Number(raw);
  return Number.isFinite(value) && value >= 0 ? value : IDLE_LOCK_MS;
}

function restartIdleTimer() {
  clearTimeout(idleTimer);
  idleTimer = null;
  const timeout = getIdleTimeout();
  if (timeout > 0 && masterPassword) {
    idleTimer = setTimeout(() => lockVault(), timeout);
  }
}

async function clearClipboard() {
  const inv = getTauriInvoke();
  if (inv) {
    // Native clear: works while the window is hidden or unfocused, where the
    // browser clipboard API refuses the write.
    try { await inv('clear_clipboard'); } catch (_) {}
    return;
  }
  try {
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText('').catch(() => {});
    }
  } catch (_) {
    // Clipboard API unavailable (e.g. insecure context) - nothing to clear.
  }
}

function scheduleClipboardClear() {
  clearTimeout(clipboardTimer);
  clipboardTimer = setTimeout(() => {
    clearClipboard();
    clipboardTimer = null;
  }, CLIPBOARD_CLEAR_MS);
}

// In the desktop app the Rust side writes the clipboard and arms its own timed
// wipe, so the key is cleared even after the window loses focus. Browsers refuse
// clipboard writes from unfocused tabs, so there the JS timer is best-effort.
async function copyText(text) {
  const inv = getTauriInvoke();
  if (inv) {
    await inv('copy_to_clipboard', { text });
    return;
  }
  if (!navigator.clipboard?.writeText) {
    throw new Error('Clipboard is unavailable in this context.');
  }
  await navigator.clipboard.writeText(text);
  scheduleClipboardClear();
}

// ─── Screen switching ─────────────────────────────────────────────────────────
function showScreen(id) {
  document.querySelectorAll('.screen').forEach(s => s.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  document.getElementById(id).style.display = '';
}

// ─── Modal helpers ─────────────────────────────────────────────────────────────
function openModal(id) {
  const el = document.getElementById(id);
  el.style.display = 'flex';
}
function closeModal(id) {
  document.getElementById(id).style.display = 'none';
}

document.querySelectorAll('[data-modal]').forEach(btn => {
  btn.addEventListener('click', () => closeModal(btn.dataset.modal));
});

document.querySelectorAll('.modal-overlay').forEach(overlay => {
  overlay.addEventListener('click', e => {
    if (e.target === overlay) closeModal(overlay.id);
  });
});

// ─── Eye toggle ───────────────────────────────────────────────────────────────
document.querySelectorAll('.eye-btn[data-target]').forEach(btn => {
  btn.addEventListener('click', () => {
    const input = document.getElementById(btn.dataset.target);
    input.type = input.type === 'password' ? 'text' : 'password';
  });
});

document.getElementById('toggle-pw').addEventListener('click', () => {
  const input = document.getElementById('master-pw');
  input.type = input.type === 'password' ? 'text' : 'password';
});

// ─── Auth flow ─────────────────────────────────────────────────────────────────
function applyAuthMode(mode) {
  const creating = mode === 'create';
  const failed = mode === 'error';
  const btnText = document.getElementById('auth-btn-text');
  const submitBtn = document.getElementById('auth-submit');
  const retryBtn = document.getElementById('btn-auth-retry');
  const pwInput = document.getElementById('master-pw');
  const confirmInput = document.getElementById('confirm-pw');

  if (failed) {
    document.getElementById('auth-title').textContent = 'Vault Unavailable';
    document.getElementById('auth-subtitle').textContent = 'Nutcracker could not check your vault status. Nothing was changed.';
    btnText.textContent = 'Unlock';
  } else if (creating) {
    document.getElementById('auth-title').textContent = 'Create Vault';
    document.getElementById('auth-subtitle').textContent = "Set a master password to protect your API keys. Don't forget it — there's no recovery.";
    btnText.textContent = 'Create Vault';
  } else {
    document.getElementById('auth-title').textContent = 'Unlock Vault';
    document.getElementById('auth-subtitle').textContent = 'Enter your master password to access your API keys.';
    btnText.textContent = 'Unlock';
  }

  document.getElementById('confirm-pw-group').style.display = creating ? '' : 'none';
  document.getElementById('pw-strength').style.display = creating ? '' : 'none';
  document.getElementById('btn-generate-pw').style.display = creating ? 'inline-flex' : 'none';
  pwInput.type = 'password';
  pwInput.disabled = failed;
  confirmInput.disabled = failed;
  submitBtn.style.display = failed ? 'none' : '';
  submitBtn.disabled = false;
  retryBtn.style.display = failed ? '' : 'none';
  renderStrengthMeter(document.getElementById('pw-strength'), creating ? pwInput.value.trim() : '');
}

async function initAuth() {
  const errEl = document.getElementById('auth-error');
  errEl.textContent = '';
  document.getElementById('auth-title').textContent = 'Checking Vault…';
  document.getElementById('auth-subtitle').textContent = 'Verifying your local vault status.';
  let res;
  try {
    res = await vault.exists();
  } catch (e) {
    res = { ok: false, error: errorMessage(e) };
  }
  if (!res || !res.ok) {
    // Never fall through to "Create Vault" when the status check failed.
    applyAuthMode('error');
    errEl.textContent = (res && res.error) || 'Failed to check vault status.';
    return;
  }
  applyAuthMode(res.exists ? 'unlock' : 'create');
}

document.getElementById('btn-auth-retry').addEventListener('click', initAuth);

document.getElementById('master-pw').addEventListener('input', () => {
  renderStrengthMeter(document.getElementById('pw-strength'), document.getElementById('master-pw').value.trim());
});

document.getElementById('btn-generate-pw').addEventListener('click', () => {
  fillGeneratedPassword('master-pw', 'confirm-pw', document.getElementById('pw-strength'));
  showToast('Strong password generated — store it somewhere safe.', 'success');
});

document.getElementById('auth-submit').addEventListener('click', handleAuth);
document.getElementById('master-pw').addEventListener('keydown', e => { if (e.key === 'Enter') handleAuth(); });
document.getElementById('confirm-pw').addEventListener('keydown', e => { if (e.key === 'Enter') handleAuth(); });

async function handleAuth() {
  const pw = document.getElementById('master-pw').value.trim();
  const errEl = document.getElementById('auth-error');
  errEl.textContent = '';
  if (!pw) { errEl.textContent = 'Please enter your master password.'; return; }

  const existsRes = await vault.exists();
  if (!existsRes || !existsRes.ok) {
    errEl.textContent = (existsRes && existsRes.error) || 'Failed to check vault status. Please retry.';
    return;
  }
  const exists = Boolean(existsRes.exists);

  const btn = document.getElementById('auth-submit');
  const spinner = document.getElementById('auth-spinner');
  const btnText = document.getElementById('auth-btn-text');
  btn.disabled = true; spinner.style.display = 'inline-block'; btnText.style.display = 'none';

  if (!exists) {
    const confirm = document.getElementById('confirm-pw').value.trim();
    if (pw.length < MIN_PASSWORD_LEN) {
      errEl.textContent = `Password must be at least ${MIN_PASSWORD_LEN} characters.`;
      btn.disabled = false; spinner.style.display = 'none'; btnText.style.display = '';
      return;
    }
    if (pw !== confirm) {
      errEl.textContent = 'Passwords do not match.';
      btn.disabled = false; spinner.style.display = 'none'; btnText.style.display = '';
      return;
    }
    const res = await vault.create(pw);
    if (!res.ok) {
      errEl.textContent = res.error;
      btn.disabled = false; spinner.style.display = 'none'; btnText.style.display = '';
      return;
    }
    masterPassword = pw;
    vaultData = { entries: [] };
  } else {
    const res = await vault.unlock(pw);
    if (!res.ok) {
      errEl.textContent = res.error;
      btn.disabled = false; spinner.style.display = 'none'; btnText.style.display = '';
      return;
    }
    masterPassword = pw;
    vaultData = res.data;
  }

  btn.disabled = false; spinner.style.display = 'none'; btnText.style.display = '';
  document.getElementById('master-pw').value = '';
  document.getElementById('confirm-pw').value = '';
  enterApp();
}

// ─── App Initialization ────────────────────────────────────────────────────────
function enterApp() {
  showScreen('screen-app');
  renderCategories();
  renderKeys();
  loadVaultPath();
  refreshKdfInfo();
  restartIdleTimer();
}

function lockVault() {
  clearTimeout(idleTimer);
  idleTimer = null;
  clearTimeout(clipboardTimer);
  clipboardTimer = null;
  clearClipboard();  // never leave a copied API key in the clipboard after locking
  document.querySelectorAll('.modal-overlay').forEach(el => { el.style.display = 'none'; });
  masterPassword = null;
  vaultData = { entries: [] };
  activeView = '__all__';
  selectionMode = false;
  selectedIds.clear();
  deleteTarget = null;
  scrubSecrets();
  showScreen('screen-auth');
  initAuth();
}

// Hidden screens and modals keep whatever was rendered or typed in them, so
// locking also empties every element and variable that may hold a secret.
const SECRET_MARKUP_IDS = ['key-grid', 'view-list', 'category-list', 'confirm-message', 'toast'];
const SECRET_TEXT_IDS = [
  'view-platform', 'view-platform-val', 'view-category-val', 'view-label-val',
  'view-key-val', 'view-notes-val', 'view-date-val', 'view-lastused-val',
];
const SECRET_INPUT_IDS = [
  'key-value', 'key-notes', 'key-platform', 'key-category', 'key-label',
  'old-pw', 'new-pw', 'new-pw-confirm', 'export-passphrase', 'import-passphrase',
  'import-file', 'export-path', 'search-input',
];
const PASSWORD_INPUT_IDS = [
  'key-value', 'old-pw', 'new-pw', 'new-pw-confirm', 'export-passphrase', 'import-passphrase',
];

function scrubSecrets() {
  SECRET_MARKUP_IDS.forEach(id => { document.getElementById(id).innerHTML = ''; });
  SECRET_TEXT_IDS.forEach(id => { document.getElementById(id).textContent = ''; });
  SECRET_INPUT_IDS.forEach(id => { document.getElementById(id).value = ''; });
  PASSWORD_INPUT_IDS.forEach(id => { document.getElementById(id).type = 'password'; });
  importFileText = null;
  editingId = null;
  viewingId = null;
  keyRevealed = false;
}

document.getElementById('btn-lock').addEventListener('click', lockVault);

async function saveVault() {
  const res = await vault.save(masterPassword, vaultData);
  if (!res.ok) { showToast('Save failed: ' + res.error, 'error'); return false; }
  return true;
}

// ─── Categories & library views ───────────────────────────────────────────────
function getCategories() {
  const cats = new Map();
  vaultData.entries.forEach(e => {
    const cat = (e.category || 'Uncategorized').trim();
    cats.set(cat, (cats.get(cat) || 0) + 1);
  });
  return cats;
}

function viewTitle(view) {
  if (view === '__all__') return 'All Keys';
  if (view === '__fav__') return 'Favorites';
  if (view === '__recent__') return 'Recently Used';
  return view;
}

function setActiveView(view) {
  activeView = view;
  selectedIds.clear();
  renderCategories();
  renderKeys();
}

function renderCategories() {
  const viewList = document.getElementById('view-list');
  viewList.innerHTML = '';

  const views = [
    { id: '__all__', label: 'All Keys', count: vaultData.entries.length },
    { id: '__fav__', label: '★ Favorites', count: vaultData.entries.filter(e => e.favorite).length },
    { id: '__recent__', label: 'Recently Used', count: vaultData.entries.filter(e => e.lastUsedAt).length },
  ];
  views.forEach(v => {
    const li = document.createElement('li');
    li.className = activeView === v.id ? 'active' : '';
    li.innerHTML = `<span>${escHtml(v.label)}</span><span class="cat-count">${v.count}</span>`;
    li.addEventListener('click', () => setActiveView(v.id));
    viewList.appendChild(li);
  });

  const list = document.getElementById('category-list');
  list.innerHTML = '';
  const cats = getCategories();
  cats.forEach((count, name) => {
    const li = document.createElement('li');
    li.className = activeView === name ? 'active' : '';
    li.innerHTML = `<span>${escHtml(name)}</span><span class="cat-count">${count}</span>`;
    li.addEventListener('click', () => setActiveView(name));
    list.appendChild(li);
  });

  const dl = document.getElementById('category-suggestions');
  dl.innerHTML = '';
  const names = new Set(PLATFORM_PRESETS.map(p => p.category).filter(Boolean));
  cats.forEach((_, name) => names.add(name));
  Array.from(names).sort((a, b) => a.localeCompare(b)).forEach(name => {
    const opt = document.createElement('option');
    opt.value = name;
    dl.appendChild(opt);
  });
}

// ─── Key rendering ─────────────────────────────────────────────────────────────
function getFilteredEntries() {
  const query = document.getElementById('search-input').value.toLowerCase().trim();
  const entries = vaultData.entries.filter(e => {
    let inView = false;
    if (activeView === '__all__') inView = true;
    else if (activeView === '__fav__') inView = Boolean(e.favorite);
    else if (activeView === '__recent__') inView = Boolean(e.lastUsedAt);
    else inView = (e.category || 'Uncategorized') === activeView;
    if (!inView) return false;
    if (!query) return true;
    return [e.platform, e.label, e.category, e.notes]
      .some(v => (v || '').toLowerCase().includes(query));
  });

  if (activeView === '__recent__') {
    return entries.sort((a, b) => new Date(b.lastUsedAt) - new Date(a.lastUsedAt));
  }
  // Favorites are pinned to the top of every other view.
  return entries.sort((a, b) => Number(Boolean(b.favorite)) - Number(Boolean(a.favorite)));
}

function updateBulkBar(entries) {
  const bar = document.getElementById('bulk-bar');
  document.getElementById('btn-select-mode').textContent = selectionMode ? 'Cancel' : 'Select';
  bar.style.display = selectionMode ? 'flex' : 'none';
  if (!selectionMode) return;
  document.getElementById('bulk-count').textContent = `${selectedIds.size} selected`;
  const allVisibleSelected = entries.length > 0 && entries.every(e => selectedIds.has(e.id));
  document.getElementById('btn-select-all').textContent = allVisibleSelected ? 'Clear all' : 'Select all';
  document.getElementById('btn-bulk-move').disabled = selectedIds.size === 0;
  document.getElementById('btn-bulk-delete').disabled = selectedIds.size === 0;
}

function renderKeys() {
  const grid = document.getElementById('key-grid');
  const emptyState = document.getElementById('empty-state');
  const entries = getFilteredEntries();

  document.getElementById('view-title').textContent = viewTitle(activeView);
  document.getElementById('key-count').textContent = `${entries.length} key${entries.length !== 1 ? 's' : ''}`;

  updateBulkBar(entries);

  grid.innerHTML = '';
  if (entries.length === 0) { emptyState.style.display = 'flex'; return; }
  emptyState.style.display = 'none';

  entries.forEach(entry => {
    const selected = selectedIds.has(entry.id);
    const card = document.createElement('div');
    card.className = 'key-card'
      + (entry.favorite ? ' is-favorite' : '')
      + (selectionMode ? ' selectable' : '')
      + (selected ? ' selected' : '');
    card.innerHTML = `
      <div class="key-card-top">
        ${selectionMode ? `<input type="checkbox" class="card-select" data-action="select" data-id="${escHtml(entry.id)}" ${selected ? 'checked' : ''} aria-label="Select key" />` : ''}
        <div class="key-card-platform">
          ${platformBadgeHtml(entry.platform)}
          <span>${escHtml(entry.platform)}</span>
        </div>
        ${selectionMode ? '' : `<button class="star-btn${entry.favorite ? ' active' : ''}" data-action="favorite" data-id="${escHtml(entry.id)}" title="${entry.favorite ? 'Remove from favorites' : 'Add to favorites'}">${entry.favorite ? '★' : '☆'}</button>`}
      </div>
      <div class="key-card-label">${escHtml(entry.label || '—')}</div>
      <div class="key-card-value">${escHtml(maskKey(entry.value))}</div>
      <div class="key-card-meta">
        ${entry.category ? `<span class="key-card-category">${escHtml(entry.category)}</span>` : ''}
        ${entry.lastUsedAt ? `<span class="key-card-used">Used ${escHtml(relativeTime(entry.lastUsedAt))}</span>` : ''}
      </div>
      ${selectionMode ? '' : `<div class="key-card-actions">
        <button class="btn btn-ghost btn-sm" data-action="copy" data-id="${escHtml(entry.id)}">Copy Key</button>
        <button class="btn btn-ghost btn-sm" data-action="view" data-id="${escHtml(entry.id)}">View</button>
      </div>`}
    `;
    grid.appendChild(card);
  });

  grid.querySelectorAll('[data-action="copy"]').forEach(btn => {
    btn.addEventListener('click', e => { e.stopPropagation(); copyKey(btn.dataset.id); });
  });
  grid.querySelectorAll('[data-action="view"]').forEach(btn => {
    btn.addEventListener('click', e => { e.stopPropagation(); viewKey(btn.dataset.id); });
  });
  grid.querySelectorAll('[data-action="favorite"]').forEach(btn => {
    btn.addEventListener('click', e => { e.stopPropagation(); toggleFavorite(btn.dataset.id); });
  });
  grid.querySelectorAll('[data-action="select"]').forEach(cb => {
    cb.addEventListener('click', e => e.stopPropagation());
    cb.addEventListener('change', () => toggleSelect(cb.dataset.id));
  });
  grid.querySelectorAll('.key-card').forEach(card => {
    card.addEventListener('click', (e) => {
      if (e.target.closest('[data-action]')) return;
      const holder = card.querySelector('[data-id]');
      const id = holder ? holder.dataset.id : null;
      if (!id) return;
      if (selectionMode) toggleSelect(id);
      else viewKey(id);
    });
  });
}

function toggleSelect(id) {
  if (!id) return;
  if (selectedIds.has(id)) selectedIds.delete(id);
  else selectedIds.add(id);
  renderKeys();
}

async function toggleFavorite(id) {
  const entry = vaultData.entries.find(e => e.id === id);
  if (!entry) return;
  const snapshot = vaultData.entries.map(e => ({ ...e }));
  entry.favorite = !entry.favorite;
  const ok = await saveVault();
  if (!ok) vaultData.entries = snapshot;
  renderCategories();
  renderKeys();
  if (ok) showToast(entry.favorite ? 'Added to favorites.' : 'Removed from favorites.', 'success');
}

function escHtml(str) {
  return String(str ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function copyKey(id) {
  const entry = vaultData.entries.find(e => e.id === id);
  if (!entry) return;
  copyText(entry.value).then(async () => {
    showToast('API key copied to clipboard', 'success');
    const prevUsed = entry.lastUsedAt;
    entry.lastUsedAt = new Date().toISOString();
    const ok = await saveVault();
    if (!ok) entry.lastUsedAt = prevUsed;
    if (viewingId === id) {
      document.getElementById('view-lastused-val').textContent = formatDate(entry.lastUsedAt);
    }
    renderCategories();
    renderKeys();
  }).catch(() => {
    showToast('Failed to copy key to clipboard.', 'error');
  });
}

// ─── Search ───────────────────────────────────────────────────────────────────
document.getElementById('search-input').addEventListener('input', renderKeys);

// ─── View Key ─────────────────────────────────────────────────────────────────
let keyRevealed = false;

function viewKey(id) {
  const entry = vaultData.entries.find(e => e.id === id);
  if (!entry) return;
  viewingId = id;
  keyRevealed = false;

  document.getElementById('view-platform').textContent = entry.platform;
  document.getElementById('view-platform-val').textContent = entry.platform;
  document.getElementById('view-category-val').textContent = entry.category || '—';
  document.getElementById('view-label-val').textContent = entry.label || '—';
  document.getElementById('view-key-val').textContent = maskKey(entry.value);
  document.getElementById('view-toggle-key').textContent = 'Show';
  document.getElementById('view-notes-val').textContent = entry.notes || '—';
  document.getElementById('view-date-val').textContent = formatDate(entry.createdAt);
  document.getElementById('view-lastused-val').textContent = entry.lastUsedAt ? formatDate(entry.lastUsedAt) : 'Never';
  document.getElementById('btn-view-favorite').textContent = entry.favorite ? '★ Unfavorite' : '☆ Favorite';
  openModal('modal-view');
}

document.getElementById('btn-view-favorite').addEventListener('click', async () => {
  if (!viewingId) return;
  await toggleFavorite(viewingId);
  const entry = vaultData.entries.find(e => e.id === viewingId);
  if (entry) {
    document.getElementById('btn-view-favorite').textContent = entry.favorite ? '★ Unfavorite' : '☆ Favorite';
  }
});

document.getElementById('view-toggle-key').addEventListener('click', () => {
  const entry = vaultData.entries.find(e => e.id === viewingId);
  if (!entry) return;
  keyRevealed = !keyRevealed;
  document.getElementById('view-key-val').textContent = keyRevealed ? entry.value : maskKey(entry.value);
  document.getElementById('view-toggle-key').textContent = keyRevealed ? 'Hide' : 'Show';
});

document.getElementById('view-copy-key').addEventListener('click', () => {
  if (viewingId) copyKey(viewingId);
});

document.getElementById('btn-edit-key').addEventListener('click', () => {
  closeModal('modal-view');
  editKey(viewingId);
});

document.getElementById('btn-delete-key').addEventListener('click', () => {
  const entry = vaultData.entries.find(e => e.id === viewingId);
  if (!entry) return;
  deleteTarget = { mode: 'single', id: viewingId };
  const name = entry.platform + (entry.label ? ` (${entry.label})` : '');
  document.getElementById('confirm-title').textContent = 'Delete Key?';
  const msg = document.getElementById('confirm-message');
  msg.textContent = 'This will permanently delete ';
  const strong = document.createElement('strong');
  strong.textContent = name;
  msg.appendChild(strong);
  msg.appendChild(document.createTextNode('. This action cannot be undone.'));
  closeModal('modal-view');
  openModal('modal-confirm');
});

// ─── Add / Edit ────────────────────────────────────────────────────────────────
function syncPresetCategory() {
  const platform = document.getElementById('key-platform').value.trim();
  const preset = getPlatformPreset(platform);
  const catEl = document.getElementById('key-category');
  const current = catEl.value.trim();
  if (preset.category && (!current || current === autoCategoryValue)) {
    catEl.value = preset.category;
    autoCategoryValue = preset.category;
  }
}

document.getElementById('key-platform').addEventListener('input', syncPresetCategory);

document.getElementById('btn-add').addEventListener('click', () => {
  editingId = null;
  autoCategoryValue = null;
  document.getElementById('modal-key-title').textContent = 'Add API Key';
  document.getElementById('key-platform').value = '';
  const isSpecialView = activeView.startsWith('__');
  document.getElementById('key-category').value = isSpecialView ? '' : activeView;
  document.getElementById('key-label').value = '';
  document.getElementById('key-value').value = '';
  document.getElementById('key-notes').value = '';
  document.getElementById('modal-key-error').textContent = '';
  openModal('modal-key');
  document.getElementById('key-platform').focus();
});

function editKey(id) {
  const entry = vaultData.entries.find(e => e.id === id);
  if (!entry) return;
  editingId = id;
  autoCategoryValue = null;
  document.getElementById('modal-key-title').textContent = 'Edit API Key';
  document.getElementById('key-platform').value = entry.platform;
  document.getElementById('key-category').value = entry.category || '';
  document.getElementById('key-label').value = entry.label || '';
  document.getElementById('key-value').value = entry.value;
  document.getElementById('key-notes').value = entry.notes || '';
  document.getElementById('modal-key-error').textContent = '';
  openModal('modal-key');
}

document.getElementById('btn-save-key').addEventListener('click', async () => {
  const platform = document.getElementById('key-platform').value.trim();
  let category   = document.getElementById('key-category').value.trim();
  const label    = document.getElementById('key-label').value.trim();
  const value    = document.getElementById('key-value').value.trim();
  const notes    = document.getElementById('key-notes').value.trim();
  const errEl    = document.getElementById('modal-key-error');

  if (!platform) { errEl.textContent = 'Platform name is required.'; return; }
  if (!value)    { errEl.textContent = 'API key value is required.'; return; }
  if (!category) category = getPlatformPreset(platform).category || '';
  errEl.textContent = '';

  const snapshot = vaultData.entries.map(e => ({ ...e }));
  if (editingId) {
    const idx = vaultData.entries.findIndex(e => e.id === editingId);
    if (idx !== -1) vaultData.entries[idx] = { ...vaultData.entries[idx], platform, category, label, value, notes };
  } else {
    vaultData.entries.push({
      id: uuid(), platform, category, label, value, notes,
      favorite: false, lastUsedAt: null, createdAt: new Date().toISOString(),
    });
  }

  const ok = await saveVault();
  if (ok) {
    closeModal('modal-key');
    renderCategories();
    renderKeys();
    showToast(editingId ? 'Key updated.' : 'Key added.', 'success');
  } else {
    // Roll back in-memory state so UI never diverges from the on-disk vault
    vaultData.entries = snapshot;
  }
});

// ─── Delete & bulk operations ──────────────────────────────────────────────────
document.getElementById('btn-confirm-delete').addEventListener('click', async () => {
  if (!deleteTarget) return;
  const ids = new Set(deleteTarget.mode === 'bulk' ? deleteTarget.ids : [deleteTarget.id]);
  const snapshot = vaultData.entries.map(e => ({ ...e }));
  vaultData.entries = vaultData.entries.filter(e => !ids.has(e.id));
  const ok = await saveVault();
  if (ok) {
    closeModal('modal-confirm');
    deleteTarget = null;
    if (selectionMode) {
      selectionMode = false;
      selectedIds.clear();
    }
    renderCategories();
    renderKeys();
    showToast(ids.size > 1 ? `${ids.size} keys deleted.` : 'Key deleted.', 'success');
  } else {
    // Roll back in-memory state so UI never diverges from the on-disk vault
    vaultData.entries = snapshot;
  }
});

document.getElementById('btn-select-mode').addEventListener('click', () => {
  selectionMode = !selectionMode;
  selectedIds.clear();
  renderKeys();
});

document.getElementById('btn-bulk-cancel').addEventListener('click', () => {
  selectionMode = false;
  selectedIds.clear();
  renderKeys();
});

document.getElementById('btn-select-all').addEventListener('click', () => {
  const entries = getFilteredEntries();
  const allSelected = entries.length > 0 && entries.every(e => selectedIds.has(e.id));
  if (allSelected) entries.forEach(e => selectedIds.delete(e.id));
  else entries.forEach(e => selectedIds.add(e.id));
  renderKeys();
});

document.getElementById('btn-bulk-delete').addEventListener('click', () => {
  const ids = Array.from(selectedIds);
  if (!ids.length) return;
  deleteTarget = { mode: 'bulk', ids };
  document.getElementById('confirm-title').textContent = `Delete ${ids.length} Key${ids.length !== 1 ? 's' : ''}?`;
  document.getElementById('confirm-message').textContent =
    `This will permanently delete ${ids.length} selected key${ids.length !== 1 ? 's' : ''}. This action cannot be undone.`;
  openModal('modal-confirm');
});

document.getElementById('btn-bulk-move').addEventListener('click', () => {
  if (!selectedIds.size) return;
  document.getElementById('bulk-move-desc').textContent =
    `Move ${selectedIds.size} selected key${selectedIds.size !== 1 ? 's' : ''} to a category. Leave blank for Uncategorized.`;
  document.getElementById('bulk-move-category').value = '';
  openModal('modal-bulk-move');
  document.getElementById('bulk-move-category').focus();
});

document.getElementById('btn-confirm-bulk-move').addEventListener('click', async () => {
  const category = document.getElementById('bulk-move-category').value.trim();
  const ids = new Set(selectedIds);
  if (!ids.size) return;
  const snapshot = vaultData.entries.map(e => ({ ...e }));
  vaultData.entries.forEach(e => { if (ids.has(e.id)) e.category = category; });
  const ok = await saveVault();
  if (ok) {
    closeModal('modal-bulk-move');
    selectionMode = false;
    selectedIds.clear();
    renderCategories();
    renderKeys();
    showToast(`${ids.size} key${ids.size !== 1 ? 's' : ''} moved${category ? ' to ' + category : ''}.`, 'success');
  } else {
    vaultData.entries = snapshot;
    renderKeys();
  }
});

// ─── Settings ─────────────────────────────────────────────────────────────────
document.getElementById('btn-settings').addEventListener('click', () => {
  document.getElementById('old-pw').value = '';
  document.getElementById('new-pw').value = '';
  document.getElementById('new-pw-confirm').value = '';
  document.getElementById('new-pw').type = 'password';
  document.getElementById('new-pw-confirm').type = 'password';
  renderStrengthMeter(document.getElementById('settings-pw-strength'), '');
  document.getElementById('settings-error').textContent = '';
  document.getElementById('idle-timeout').value = String(getIdleTimeout());
  refreshKdfInfo();
  openModal('modal-settings');
});

document.getElementById('new-pw').addEventListener('input', () => {
  renderStrengthMeter(document.getElementById('settings-pw-strength'), document.getElementById('new-pw').value.trim());
});

document.getElementById('btn-generate-new-pw').addEventListener('click', () => {
  fillGeneratedPassword('new-pw', 'new-pw-confirm', document.getElementById('settings-pw-strength'));
  showToast('Strong password generated — store it somewhere safe.', 'success');
});

document.getElementById('idle-timeout').addEventListener('change', (e) => {
  localStorage.setItem(IDLE_STORAGE_KEY, e.target.value);
  restartIdleTimer();
  showToast('Auto-lock timeout updated.', 'success');
});

document.getElementById('btn-change-pw').addEventListener('click', async () => {
  const oldPw   = document.getElementById('old-pw').value.trim();
  const newPw   = document.getElementById('new-pw').value.trim();
  const confirmPw = document.getElementById('new-pw-confirm').value.trim();
  const errEl   = document.getElementById('settings-error');

  if (!oldPw || !newPw) { errEl.textContent = 'All fields are required.'; return; }
  if (newPw.length < MIN_PASSWORD_LEN) { errEl.textContent = `New password must be at least ${MIN_PASSWORD_LEN} characters.`; return; }
  if (newPw !== confirmPw) { errEl.textContent = 'New passwords do not match.'; return; }
  errEl.textContent = '';

  const res = await vault.changePassword(oldPw, newPw);
  if (!res.ok) { errEl.textContent = res.error; return; }

  masterPassword = newPw;
  await refreshKdfInfo();
  closeModal('modal-settings');
  showToast('Master password changed successfully.', 'success');
});

const KDF_LABELS = {
  argon2id: 'Argon2id (recommended)',
  'pbkdf2-sha256': 'PBKDF2-HMAC-SHA256 (legacy)',
};

async function refreshKdfInfo() {
  const label = document.getElementById('vault-kdf-display');
  const btn = document.getElementById('btn-migrate-kdf');
  const note = document.getElementById('vault-kdf-note');
  if (!label || !btn) return;
  const res = await vault.info();
  if (!res.ok) {
    label.textContent = 'Unknown';
    btn.style.display = 'none';
    if (note) note.textContent = 'Could not determine how this vault is encrypted.';
    return;
  }
  const legacyKdf = res.kdf !== 'argon2id';
  const oldFormat = typeof res.format === 'number' && res.format < VAULT_FORMAT_LATEST;
  label.textContent = (KDF_LABELS[res.kdf] || res.kdf) + (oldFormat ? ` · format v${res.format}` : '');
  btn.style.display = legacyKdf || oldFormat ? '' : 'none';
  btn.disabled = false;
  btn.textContent = legacyKdf ? 'Upgrade to Argon2id' : 'Upgrade vault format';
  if (note) {
    note.textContent = legacyKdf
      ? 'This vault uses the legacy key derivation function. Upgrade to Argon2id — your keys stay intact and only the vault file is re-encrypted.'
      : oldFormat
        ? 'This vault file predates format v3, whose header is authenticated against tampering. Upgrade — your keys stay intact and only the vault file is re-encrypted.'
        : 'Your vault is protected with Argon2id, the recommended memory-hard key derivation function.';
  }
}

document.getElementById('btn-migrate-kdf').addEventListener('click', async () => {
  const btn = document.getElementById('btn-migrate-kdf');
  btn.disabled = true;
  const wasLegacyKdf = document.getElementById('vault-kdf-display').textContent.includes('PBKDF2');
  const res = await vault.migrate(masterPassword);
  if (!res.ok) {
    btn.disabled = false;
    showToast('Upgrade failed: ' + res.error, 'error');
    return;
  }
  if (res.migrated) {
    showToast(wasLegacyKdf ? 'Vault upgraded to Argon2id.' : 'Vault format upgraded.', 'success');
  }
  await refreshKdfInfo();
});

function syncExportFormat() {
  const encrypted = document.getElementById('export-format').value === 'encrypted';
  const pathInput = document.getElementById('export-path');
  const newDefault = encrypted ? '~/nutcracker-export.ncexport' : '~/nutcracker-export.json';
  const oldDefault = encrypted ? '~/nutcracker-export.json' : '~/nutcracker-export.ncexport';
  if (pathInput.value.trim() === oldDefault) pathInput.value = '';
  pathInput.placeholder = newDefault;
  document.getElementById('export-passphrase-group').style.display = encrypted ? '' : 'none';
  document.getElementById('export-desc').textContent = encrypted
    ? 'Encrypt the export with AES-256-GCM. Leave the passphrase blank to reuse your master password.'
    : 'Export all your API keys as a plain JSON file. Keep this file secure!';
  if (!encrypted) {
    document.getElementById('export-passphrase').value = '';
    renderStrengthMeter(document.getElementById('export-pw-strength'), '');
  }
}

document.getElementById('btn-export').addEventListener('click', () => {
  document.getElementById('export-format').value = 'encrypted';
  document.getElementById('export-path').value = '';
  document.getElementById('export-passphrase').value = '';
  document.getElementById('export-error').textContent = '';
  syncExportFormat();
  renderStrengthMeter(document.getElementById('export-pw-strength'), '');
  openModal('modal-export');
  document.getElementById('export-path').focus();
});

document.getElementById('export-format').addEventListener('change', syncExportFormat);

document.getElementById('export-passphrase').addEventListener('input', () => {
  renderStrengthMeter(document.getElementById('export-pw-strength'), document.getElementById('export-passphrase').value.trim());
});

document.getElementById('btn-confirm-export').addEventListener('click', async () => {
  const encrypted = document.getElementById('export-format').value === 'encrypted';
  const dest = document.getElementById('export-path').value.trim();
  const passphrase = document.getElementById('export-passphrase').value.trim();
  const errEl = document.getElementById('export-error');
  const exportPath = dest || undefined;
  errEl.textContent = '';
  if (encrypted && passphrase && passphrase.length < MIN_PASSWORD_LEN) {
    errEl.textContent = `Export passphrase must be at least ${MIN_PASSWORD_LEN} characters.`;
    return;
  }
  const res = await vault.export(masterPassword, exportPath, encrypted, encrypted ? passphrase : '');
  if (res.ok) {
    closeModal('modal-export');
    const defaultPath = encrypted ? '~/nutcracker-export.ncexport' : '~/nutcracker-export.json';
    showToast((encrypted ? 'Encrypted export saved to ' : 'Exported successfully to ') + (exportPath || defaultPath), 'success');
  } else {
    errEl.textContent = res.error || 'Export failed.';
  }
});

async function loadVaultPath() {
  const p = await vault.getPath();
  document.getElementById('vault-path-display').textContent = p || '—';
}

// ─── Import ───────────────────────────────────────────────────────────────────
let importFileText = null;

function syncImportMode() {
  const replace = document.getElementById('import-mode').value === 'replace';
  const confirmWrap = document.getElementById('import-replace-confirm-wrap');
  const confirmBox = document.getElementById('import-replace-confirm');
  const submitBtn = document.getElementById('btn-confirm-import');
  confirmWrap.style.display = replace ? '' : 'none';
  if (!replace) confirmBox.checked = false;
  submitBtn.disabled = replace && !confirmBox.checked;
}

document.getElementById('btn-import').addEventListener('click', () => {
  importFileText = null;
  document.getElementById('import-file').value = '';
  document.getElementById('import-mode').value = 'merge';
  document.getElementById('import-passphrase').value = '';
  document.getElementById('import-passphrase-group').style.display = 'none';
  document.getElementById('import-error').textContent = '';
  document.getElementById('import-desc').textContent = 'Supports encrypted exports (.ncexport), Nutcracker JSON exports, and .env files (KEY=VALUE).';
  syncImportMode();
  openModal('modal-import');
});

document.getElementById('import-mode').addEventListener('change', syncImportMode);
document.getElementById('import-replace-confirm').addEventListener('change', syncImportMode);

document.getElementById('import-file').addEventListener('change', async (e) => {
  const file = e.target.files && e.target.files[0];
  importFileText = null;
  const desc = document.getElementById('import-desc');
  const errEl = document.getElementById('import-error');
  errEl.textContent = '';
  if (!file) return;
  try {
    importFileText = await file.text();
  } catch {
    errEl.textContent = 'Could not read the selected file.';
    return;
  }
  const trimmed = importFileText.replace(/^\uFEFF/, '').trim();
  let hint = 'Unknown format';
  let needsPassphrase = false;
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && parsed.format === 'nutcracker-encrypted-export') {
        hint = 'Encrypted export (.ncexport) — enter the export passphrase, or leave it blank if you used your master password.';
        needsPassphrase = true;
      } else if (parsed && Array.isArray(parsed.entries)) {
        hint = `Nutcracker JSON export — ${parsed.entries.length} entr${parsed.entries.length === 1 ? 'y' : 'ies'} detected.`;
      } else {
        hint = 'Unrecognized JSON file.';
      }
    } catch {
      hint = 'Invalid JSON file.';
    }
  } else if (trimmed) {
    const pairs = trimmed.split(/\r?\n/).filter((line) => {
      const s = line.trim();
      return s && !s.startsWith('#') && s.includes('=');
    }).length;
    hint = `.env file — ${pairs} KEY=VALUE line${pairs === 1 ? '' : 's'} detected.`;
  }
  desc.textContent = hint;
  document.getElementById('import-passphrase-group').style.display = needsPassphrase ? '' : 'none';
});

document.getElementById('btn-confirm-import').addEventListener('click', async () => {
  const errEl = document.getElementById('import-error');
  const mode = document.getElementById('import-mode').value;
  const passphrase = document.getElementById('import-passphrase').value.trim();
  const btn = document.getElementById('btn-confirm-import');
  errEl.textContent = '';
  if (!importFileText) {
    errEl.textContent = 'Choose an import file first.';
    return;
  }
  if (mode === 'replace' && !document.getElementById('import-replace-confirm').checked) {
    errEl.textContent = 'Confirm that replacing will discard existing keys.';
    return;
  }
  btn.disabled = true;
  try {
    const res = await vault.importFile(masterPassword, importFileText, mode, passphrase);
    if (!res.ok) {
      errEl.textContent = res.error || 'Import failed.';
      return;
    }
    const unlocked = await vault.unlock(masterPassword);
    if (unlocked.ok) {
      vaultData = unlocked.data;
      renderCategories();
      renderKeys();
    }
    closeModal('modal-import');
    const skippedNote = res.skipped ? ` (${res.skipped} skipped)` : '';
    showToast(`Imported ${res.imported} key${res.imported === 1 ? '' : 's'}${skippedNote}.`, 'success');
  } finally {
    syncImportMode();
  }
});

// ─── Boot ─────────────────────────────────────────────────────────────────────
['pointerdown', 'wheel'].forEach((evt) => {
  document.addEventListener(evt, () => {
    const now = Date.now();
    if (now - lastActivityAt > 5000) {
      lastActivityAt = now;
      restartIdleTimer();
    }
  }, { passive: true });
});

document.addEventListener('keydown', (e) => {
  lastActivityAt = Date.now();
  restartIdleTimer();
  const mod = e.metaKey || e.ctrlKey;
  if (!mod || !e.shiftKey) return;
  const key = e.key.toLowerCase();
  if (key === 'k') {
    e.preventDefault();
    if (masterPassword) {
      showScreen('screen-app');
      document.getElementById('search-input').focus();
    }
  } else if (key === 'l') {
    e.preventDefault();
    if (masterPassword) lockVault();
  }
});

document.addEventListener('visibilitychange', () => {
  if (document.hidden && masterPassword) lockVault();
});

// Native tray / hotkey / close-to-tray hides the window: wipe secrets first.
if (IS_TAURI && window.__TAURI__?.event?.listen) {
  window.__TAURI__.event.listen('nutcracker://lock', () => lockVault()).catch(() => {});
}

// Populate the platform autocomplete list from presets.
const platformDatalist = document.getElementById('platform-suggestions');
if (platformDatalist) {
  PLATFORM_PRESETS.forEach(p => {
    const opt = document.createElement('option');
    opt.value = p.name;
    platformDatalist.appendChild(opt);
  });
}

initAuth();
