'use strict';

// ─── Translations (zh-CN / en) ────────────────────────────────────────────────
const I18N = {
  'zh-CN': {
    pageTitle: 'Nutcracker — 本地优先的加密 API 密钥管理器',
    skipLink: '跳转到正文内容',
    brandAria: 'Nutcracker 首页',
    navFeatures: '核心特性',
    navSecurity: '安全架构',
    navDownload: '下载安装',
    navQuickstart: '快速开始',
    langToggle: 'EN',
    heroEyebrow: 'Tauri v2 + Rust · 本地优先 · MIT 开源',
    heroTitle: '安全守护每一把<span class="accent-text">仅展示一次</span>的 API 密钥',
    heroLead: '如同星鸦在荒野中藏匿数万颗种子并精准取回，Nutcracker 以 AES-256-GCM 本地加密金库与 ~30MB 原生桌面引擎，零云端依赖守护你的 OpenAI、Anthropic、Gemini、AWS 与 GitHub 凭据。',
    heroDownloadCta: '下载 v0.5.0 桌面版',
    heroSourceCta: '源码构建与文档',
    metricRamLabel: '常驻内存',
    metricLaunchLabel: '冷启动耗时',
    metricCryptoLabel: '对称加密',
    metricKdfLabel: '密钥衍生',
    heroCaption: 'Nutcracker 官方宣传横幅，展示 Local First. Security First. 核心理念。',
    featuresKicker: '为什么选择 Nutcracker',
    featuresTitle: '告别明文备忘录，回归纯本地轻量金库',
    featuresDesc: '现代 AI 与云服务平台生成的密钥通常仅展示一次。Nutcracker 用原生桌面性能取代笨重运行时，把密钥完全留在你自己的设备上。',
    feat1Title: 'Tauri v2 原生极轻引擎',
    feat1Desc: '直接调用 macOS WKWebView 与 Linux WebKitGTK，摆脱 Chromium/Node.js 体积负担；Linux .deb 仅 3.6 MB，macOS .zip 仅 6.8 MB。',
    feat2Title: '高强度本地密码学',
    feat2Desc: '采用 AES-256-GCM 认证加密与 Argon2id 内存硬密钥衍生（旧 PBKDF2 金库可一键升级），配合 POSIX 0600 权限与原子写入替换；内置主密码强度评估与强密码生成器，支持 AES-256-GCM 加密导出（.ncexport）及 .ncexport / JSON / .env 导入。',
    feat3Title: '高效暗色工作台',
    feat3Desc: '预置 OpenAI、Anthropic、AWS、GitHub 等平台分类与图标并支持自定义分类，按平台、标签、分类或备注实时模糊搜索，收藏置顶、最近使用排序、批量管理、掩码脱敏展示、一键复制与 JSON 导出；全局快捷键与托盘常驻、空闲/锁屏/休眠自动锁定、剪贴板自动清理；另附开发者 CLI（list / get / run -- <cmd> 按需注入环境变量）。',
    feat4Title: '双运行时 100% 互通',
    feat4Desc: 'Rust 原生核心与 Python 3 本地服务双后端镜像兼容，同一份 vault.enc 文件可跨环境无损互解，无任何厂商锁定。',
    previewKicker: '界面交互预览',
    previewTitle: '一眼定位凭据，默认脱敏保护',
    previewDesc: '下方为前端静态界面预览（仅含示例占位数据，实际加密与密钥读写均在本地桌面端完成）。',
    previewAria: 'Nutcracker 桌面端界面预览',
    previewCatsLabel: '平台分类',
    previewTabsAria: '示例平台筛选',
    catAll: '全部密钥',
    previewAllTitle: '全部密钥 (示例)',
    previewDemoBadge: '静态演示数据',
    rowNoteOpenAI: '主生产网关调用',
    rowNoteAnthropic: '本地 Coding Agent',
    rowNoteAWS: 'us-east-1 构建凭据',
    rowNoteGitHub: 'CI 自动发布',
    securityKicker: '安全与质量保障',
    securityTitle: '从内存擦除到磁盘落盘，全链路按金融级标准设计',
    securityDesc: '没有任何遥测、没有任何后台联网同步。主密码与派生密钥仅短暂存在于受保护的内存缓冲中，并在作用域结束时主动清零。',
    spec1Title: 'zeroize 内存主动擦除：',
    spec1Desc: 'Rust 原生层在作用域结束时自动覆写主密码、32 字节派生密钥及明文缓冲区。',
    spec2Title: '原子替换写入与 0600 权限：',
    spec2Desc: '金库文件写入临时文件并落盘后再原子替换，避免异常断电造成数据损坏。',
    spec3Title: '72 项自动化测试（44 Python + 28 Rust）+ 模糊与压测：',
    spec3Desc: '覆盖单字节篡改拦截、UTF-8 边界、cargo-fuzz 畸形密文探测及 5,000+ 条密钥轮换压测。',
    spec4Title: '标准化结构错误码与无头支持：',
    spec4Desc: '支持 --headless、环境变量自定义端口与金库路径，方便隔离多套环境。',
    downloadKicker: '获取 v0.5.0',
    downloadTitle: '下载原生轻量安装包',
    downloadDesc: '安装包由 GitHub Actions 在推送 tag 时自动构建并托管于 GitHub Releases（v0.5.0），原生支持 macOS 与 Linux，并附带 SHA-256 校验和。',
    macNote: '原生调用 macOS WKWebView，无 Chromium 额外开销。',
    linuxNote: '支持 Debian / Ubuntu dpkg 安装或便携 tar.gz 解压即用。',
    allReleasesLink: '在 GitHub Releases 查看 v0.5.0 完整发布说明与校验和 →',
    qsKicker: '开发者文档',
    qsTitle: '从源码运行与测试',
    qsDesc: '支持通过 Tauri/Cargo 原生编译运行，或使用 Python 本地服务模式（仅依赖 cryptography 与 argon2-cffi），并可随时运行自动化测试套件验证。',
    codeRunTitle: '源码克隆与运行',
    codeTestTitle: '运行自动化测试套件',
    copyRunAria: '复制源码运行命令',
    copyTestAria: '复制测试命令',
    envTableCaption: '环境变量与 CLI 参数配置说明',
    thEnv: '环境变量',
    thCli: 'CLI 参数',
    thDefault: '默认值',
    thDesc: '功能说明',
    envPortDesc: '本地 HTTP 后端端口（传入 0 时由系统自动分配空闲端口）',
    envFileDesc: '自定义加密金库文件的完整物理路径',
    envDirDesc: '存储金库文件的目录路径',
    envAuto: '自动检测',
    envHeadlessDesc: '禁止自启弹出浏览器；在无图形界面环境或 CI 中自动启用无头模式',
    faqAria: '常见问题',
    faqHeading: '常见问题',
    faq1Q: '为什么不直接把金库功能放到网站上在线使用？',
    faq1A: 'Nutcracker 的核心原则是 Local First（纯本地优先）：所有 API 密钥只加密保存在你本机的 ~/.nutcracker/vault.enc 文件中，并由桌面端 Rust 核心或本地 Python 服务在本地加解密，绝不经过第三方服务器或云端。',
    faq2Q: '忘记主密码还能找回吗？',
    faq2A: '不能。金库使用你的主密码经 Argon2id 衍生密钥后以 AES-256-GCM 加密，没有任何后门或云端重置机制，请务必妥善保管主密码并定期使用导出功能备份。',
    faq3Q: 'Rust 桌面版和 Python 本地服务的金库文件通用吗？',
    faq3A: '完全通用。两套运行时共用同一套密文格式与参数约定，并由 tests/test_cross_compatibility.py 持续回归验证 100% 互通。',
    footerTagline: 'Local First. Security First. · MIT 开源协议',
    footerRelease: 'v0.5.0 发布页',
    footerDocs: '中文文档',
    copiedText: '已复制',
    copyFailedText: '复制失败',
  },
  en: {
    pageTitle: 'Nutcracker — Local-First Encrypted API Key Manager',
    skipLink: 'Skip to main content',
    brandAria: 'Nutcracker home',
    navFeatures: 'Features',
    navSecurity: 'Security',
    navDownload: 'Download',
    navQuickstart: 'Quick Start',
    langToggle: '中文',
    heroEyebrow: 'Tauri v2 + Rust · Local-First · MIT Open Source',
    heroTitle: 'Protect every <span class="accent-text">shown-once</span> API key locally',
    heroLead: 'Like the nutcracker bird caching thousands of seeds across the wild, Nutcracker stores, encrypts, and retrieves all your OpenAI, Anthropic, Gemini, AWS, and GitHub keys with zero cloud lock-in.',
    heroDownloadCta: 'Download v0.5.0',
    heroSourceCta: 'Build from Source',
    metricRamLabel: 'Memory',
    metricLaunchLabel: 'Cold Launch',
    metricCryptoLabel: 'Encryption',
    metricKdfLabel: 'Key Derivation',
    heroCaption: 'Nutcracker hero banner highlighting Local First. Security First.',
    featuresKicker: 'Why Nutcracker',
    featuresTitle: 'Ditch plaintext notes for a native encrypted vault',
    featuresDesc: 'Modern AI and cloud API keys are displayed only once. Nutcracker replaces heavy runtimes with a fast native desktop vault that never leaves your device.',
    feat1Title: 'Tauri v2 Native Engine',
    feat1Desc: 'Uses macOS WKWebView and Linux WebKitGTK directly—no Chromium or Node.js bloat. Packages are just 3.6 MB (.deb) and 6.8 MB (.zip).',
    feat2Title: 'Strong Local Cryptography',
    feat2Desc: 'AES-256-GCM authenticated encryption with Argon2id memory-hard key derivation (legacy PBKDF2 vaults upgrade in one click), POSIX 0600 permissions, atomic file swap, a password strength meter and generator, plus encrypted .ncexport backups and .ncexport / JSON / .env import.',
    feat3Title: 'Developer-First Dark UI',
    feat3Desc: 'Preset categories with icons for OpenAI, Anthropic, AWS, GitHub, and more plus custom categories; fuzzy search by platform, label, category, or notes, favorites pinned to top, recent-use sorting, bulk actions, masked view, copy, JSON export, global hotkey, tray, idle/screen-lock/suspend auto-lock, and clipboard auto-clear; plus a developer CLI (list / get / run -- <cmd> injects env vars on demand).',
    feat4Title: 'Dual-Runtime Interop',
    feat4Desc: 'The native Rust core and Python 3 local server share 100% compatible vault files, preventing vendor lock-in across platforms.',
    previewKicker: 'Interface Preview',
    previewTitle: 'Find credentials fast, masked by default',
    previewDesc: 'Static UI preview with sample placeholders only — real encryption and vault operations run locally in the desktop app.',
    previewAria: 'Nutcracker desktop interface preview',
    previewCatsLabel: 'Categories',
    previewTabsAria: 'Sample category filter',
    catAll: 'All Keys',
    previewAllTitle: 'All Keys (Sample)',
    previewDemoBadge: 'Static Demo Data',
    rowNoteOpenAI: 'Primary production gateway',
    rowNoteAnthropic: 'Local coding agent',
    rowNoteAWS: 'us-east-1 deploy credentials',
    rowNoteGitHub: 'CI release automation',
    securityKicker: 'Security & Verification',
    securityTitle: 'Engineered from memory zeroization to atomic disk writes',
    securityDesc: 'Zero telemetry and zero background network sync. Master passwords and derived keys live briefly in protected buffers and are wiped on drop.',
    spec1Title: 'zeroize Memory Wiping:',
    spec1Desc: 'The Rust core actively overwrites master passwords, 32-byte derived keys, and plaintext buffers when scopes exit.',
    spec2Title: 'Atomic Write & 0600 Permissions:',
    spec2Desc: 'Writes go to a temporary file before atomically replacing vault.enc to prevent corruption on unexpected power loss.',
    spec3Title: '72 Automated Tests (44 Python + 28 Rust) + Fuzz & Stress:',
    spec3Desc: 'Covers single-byte tampering detection, UTF-8 boundaries, cargo-fuzz malformed ciphertext, and 5,000+ entry vault rotation.',
    spec4Title: 'Structured Error Codes & Headless Mode:',
    spec4Desc: 'Supports --headless and environment variables for custom ports and isolated vault paths.',
    downloadKicker: 'Get v0.5.0',
    downloadTitle: 'Download lightweight native packages',
    downloadDesc: 'Installers are built automatically by GitHub Actions on every tag and hosted on GitHub Releases (v0.5.0) for macOS and Linux, with SHA-256 checksums.',
    macNote: 'Native macOS WKWebView app with zero Chromium overhead.',
    linuxNote: 'Install via dpkg on Debian/Ubuntu or extract the portable tar.gz.',
    allReleasesLink: 'View full v0.5.0 release notes & checksums on GitHub Releases →',
    qsKicker: 'Developer Docs',
    qsTitle: 'Run from source & verify',
    qsDesc: 'Build natively with Cargo/Tauri or launch the Python local backend (needs only cryptography and argon2-cffi), and run the unified test suite anytime.',
    codeRunTitle: 'Clone & run from source',
    codeTestTitle: 'Run automated test suite',
    copyRunAria: 'Copy source run commands',
    copyTestAria: 'Copy test commands',
    envTableCaption: 'Environment Variables & CLI Options',
    thEnv: 'Environment Variable',
    thCli: 'CLI Option',
    thDefault: 'Default',
    thDesc: 'Description',
    envPortDesc: 'Local HTTP backend port (pass 0 for dynamic OS port allocation)',
    envFileDesc: 'Direct path to the encrypted vault file',
    envDirDesc: 'Directory storing the encrypted vault file',
    envAuto: 'Auto-detected',
    envHeadlessDesc: 'Disable auto-opening browser; auto-enabled on headless Linux and CI runners',
    faqAria: 'Frequently Asked Questions',
    faqHeading: 'Frequently Asked Questions',
    faq1Q: 'Why is the vault itself not hosted online on this website?',
    faq1A: 'Nutcracker is strictly Local First: all API keys remain encrypted in ~/.nutcracker/vault.enc on your machine and are decrypted only by the local Rust core or Python server—never sent to any remote server.',
    faq2Q: 'Can I recover my vault if I forget the master password?',
    faq2A: 'No. Your vault is encrypted with AES-256-GCM using a key derived with Argon2id. There is no backdoor or cloud reset, so keep your master password safe and back up exports.',
    faq3Q: 'Are vaults compatible between the Rust desktop app and Python server?',
    faq3A: 'Yes. Both runtimes share the exact same encrypted file format and are continuously verified for 100% interoperability by tests/test_cross_compatibility.py.',
    footerTagline: 'Local First. Security First. · MIT License',
    footerRelease: 'v0.5.0 Release',
    footerDocs: 'English README',
    copiedText: 'Copied',
    copyFailedText: 'Copy failed',
  },
};

let currentLang = 'zh-CN';

function applyLanguage(lang) {
  const dict = I18N[lang];
  if (!dict) return;
  currentLang = lang;
  document.documentElement.lang = lang;
  document.title = dict.pageTitle;

  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.dataset.i18n;
    if (!(key in dict)) return;
    if (key === 'heroTitle') {
      el.innerHTML = dict[key];
    } else {
      el.textContent = dict[key];
    }
  });

  document.querySelectorAll('[data-i18n-aria]').forEach((el) => {
    const key = el.dataset.i18nAria;
    if (key in dict) {
      el.setAttribute('aria-label', dict[key]);
    }
  });

  const toggleBtn = document.getElementById('lang-toggle');
  toggleBtn.setAttribute('aria-pressed', String(lang === 'en'));

  const docsLink = document.getElementById('footer-docs-link');
  if (docsLink) {
    docsLink.href = lang === 'en'
      ? 'https://github.com/yourwayai/nutcracker/blob/main/README.md'
      : 'https://github.com/yourwayai/nutcracker/blob/main/README_CN.md';
  }

  const activeTab = document.querySelector('.preview-tab.is-active');
  if (activeTab) {
    updatePreviewTitle(activeTab.dataset.cat);
  }
}

document.getElementById('lang-toggle').addEventListener('click', () => {
  applyLanguage(currentLang === 'zh-CN' ? 'en' : 'zh-CN');
});

// ─── Static UI Preview Filter ─────────────────────────────────────────────────
function updatePreviewTitle(cat) {
  const titleEl = document.getElementById('preview-view-title');
  if (cat === 'all') {
    titleEl.textContent = I18N[currentLang].previewAllTitle;
  } else {
    titleEl.textContent = currentLang === 'zh-CN' ? `${cat} (示例)` : `${cat} (Sample)`;
  }
}

document.querySelectorAll('.preview-tab').forEach((tab) => {
  tab.addEventListener('click', () => {
    const cat = tab.dataset.cat;
    document.querySelectorAll('.preview-tab').forEach((t) => {
      const active = t === tab;
      t.classList.toggle('is-active', active);
      t.setAttribute('aria-selected', String(active));
    });
    document.querySelectorAll('#preview-key-list .preview-row').forEach((row) => {
      row.hidden = cat !== 'all' && row.dataset.category !== cat;
    });
    updatePreviewTitle(cat);
  });
});

// ─── Copy Button (Invoker Commands + Fallback) ────────────────────────────────
const timers = new WeakMap();
let lastAnnouncement = '';

function report(button, ok) {
  const tip = button.nextElementSibling;
  clearTimeout(timers.get(button));
  button.removeAttribute('data-copied');
  button.removeAttribute('data-failed');

  const rawMsg = ok ? I18N[currentLang].copiedText : I18N[currentLang].copyFailedText;
  const message = rawMsg === lastAnnouncement ? `${rawMsg}\u00A0` : rawMsg;
  lastAnnouncement = message;

  tip.textContent = '';
  void button.offsetWidth;
  button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
  requestAnimationFrame(() => {
    tip.textContent = message;
  });

  timers.set(
    button,
    setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      tip.textContent = '';
    }, 2000)
  );
}

function legacyCopy(text) {
  const previousFocus = document.activeElement;
  const field = Object.assign(document.createElement('textarea'), { value: text });
  field.setAttribute('readonly', '');
  field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
  document.body.append(field);
  field.select();
  try {
    return document.execCommand('copy');
  } finally {
    field.remove();
    previousFocus?.focus({ preventScroll: true });
  }
}

async function copy(button, target) {
  const text = target.matches('input, textarea') ? target.value : target.innerText.trim();
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    report(button, true);
  } catch {
    try {
      if (!legacyCopy(text)) throw new Error('Copy failed');
      report(button, true);
    } catch {
      report(button, false);
    }
  }
}

if ('CommandEvent' in window) {
  document.addEventListener(
    'command',
    (event) => {
      if (event.command === '--copy') {
        copy(event.source, event.target);
      }
    },
    true
  );
} else {
  document.addEventListener('click', (event) => {
    if (event.defaultPrevented) return;
    const button = event.target.closest('button[command="--copy"]');
    if (!button) return;
    const target = document.getElementById(button.getAttribute('commandfor'));
    if (target) copy(button, target);
  });
}
