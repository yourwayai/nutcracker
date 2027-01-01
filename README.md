<div align="center">
  <img src="assets/logo.png" alt="Nutcracker Logo" width="260" style="border-radius: 24px;" />
  <h1>Nutcracker 🔐</h1>
  <p><strong>A lightweight, ultra-secure native desktop API key manager built with Tauri v2 + Rust</strong></p>
  <p><em>"Like the nutcracker bird caching thousands of seeds across the wild, Nutcracker securely stores, encrypts, and retrieves all your API keys with absolute precision."</em></p>

  <p>
    <a href="https://ntcrkr.app.tc/">🌐 Official Website</a> •
    <a href="README.md">English</a> •
    <a href="README_CN.md">简体中文</a>
  </p>

  <p>
    <a href="https://ntcrkr.app.tc/"><img src="https://img.shields.io/badge/Website-ntcrkr.app.tc-2563eb?style=flat-square" alt="Website" /></a>
    <img src="https://img.shields.io/badge/Platforms-macOS%20%7C%20Linux-blue?style=flat-square" alt="Platforms" />
    <img src="https://img.shields.io/badge/Architecture-Tauri%20v2%20%2B%20Rust-orange?style=flat-square" alt="Architecture" />
    <img src="https://img.shields.io/badge/Encryption-AES--256--GCM-green?style=flat-square" alt="Encryption" />
    <img src="https://img.shields.io/badge/KDF-Argon2id%20%7C%20PBKDF2-purple?style=flat-square" alt="KDF" />
    <img src="https://img.shields.io/badge/Memory%20Footprint-~30MB-emerald?style=flat-square" alt="Memory" />
  </p>

  <p>
    <img src="assets/banner.jpg" alt="Nutcracker Banner" width="100%" style="border-radius: 16px;" />
  </p>
</div>

---

## 🌟 Why Nutcracker?

Most API keys for modern AI platforms and cloud services (OpenAI, Anthropic, Gemini, AWS, GitHub) are displayed **only once** upon generation. Storing them in plaintext files, note apps, or unencrypted shell profiles risks severe security leaks.

**Nutcracker** provides a unified, local-first encrypted vault for all your API keys with zero cloud lock-in, zero telemetry, and instant desktop access.

---

## 🛡️ Architecture & Security Features

- **Tauri v2 Native Desktop Engine**:
  - Leverages macOS WKWebView and Linux WebKitGTK directly—**no Chromium/Node.js bloat**.
  - Tiny memory footprint (**~30MB**) and instant (<50ms) startup time.
  - Lightweight native packages: **3.6 MB** (Linux `.deb`) and **6.8 MB** (macOS `.zip`).
- **Military-Grade Cryptography**:
  - **AES-256-GCM** authenticated symmetric encryption.
  - **Argon2id** key derivation (memory-hard, 19 MiB / 2 passes) for all new and changed vaults, with **PBKDF2-HMAC-SHA256** (310,000 iterations) kept for legacy vaults. Legacy vaults unlock normally and can be upgraded to Argon2id in one click from Settings (changing the master password also upgrades automatically).
  - Versioned vault header (`NCKV` v3) with self-describing KDF parameters, authenticated as AES-GCM AAD, so a tampered header (e.g. weakened Argon2id parameters or a relabelled version byte) fails authentication instead of being parsed as genuine. v2 files upgrade automatically on the next save; legacy PBKDF2 vaults via the one-click upgrade. Identical format in the Rust core and Python fallback.
  - POSIX `0600` strict file permissions and atomic write/swap to eliminate vault corruption risks; a `vault.enc.bak` snapshot (also `0600`) is taken before password changes, KDF upgrades and replace-mode imports. The snapshot is re-encrypted whenever the master password or KDF changes (so a superseded password never keeps unlocking a copy of the vault) and is deleted automatically after 7 days.
- **Modern Dark UI**:
  - Preset platform categories with icons and brand colors (OpenAI, Anthropic, AWS, GitHub, Stripe, Google, Groq, and more) plus custom categories; new entries are auto-categorized.
  - Instant fuzzy search across platform, label, category, and notes; favorites pinned to the top and a Recently Used view sorted by last use.
  - One-click copy-to-clipboard with masked credential view; batch selection to delete or move entries between categories.
  - Master password strength meter and cryptographically secure password generator; master password migration.
  - Export as plain JSON or as a portable AES-256-GCM encrypted file (`.ncexport`, PBKDF2-HMAC-SHA256 with 310,000 iterations, optional independent passphrase or master password fallback).
  - Import keys from `.ncexport` encrypted exports (export passphrase or master password), Nutcracker JSON exports, or bulk `.env` files (`KEY=VALUE`, comments and blank lines ignored, platform inferred from prefixes such as `OPENAI_`, `AWS_`, `GITHUB_`), with merge-dedupe or replace modes.
- **Instant Access & Safety Defaults**:
  - Global hotkey **Ctrl/Cmd+Shift+N** and system tray: show/hide instantly; closing the window hides it to tray instead of quitting.
  - Configurable idle auto-lock (1 / 5 / 15 / 30 minutes or never); locks immediately when the window is hidden or the page becomes invisible.
  - Locks automatically when the OS screen locks (macOS) or the machine wakes from sleep/suspend (all platforms).
  - Copied keys are wiped from the clipboard after 30 seconds (a value you copied elsewhere in the meantime is left alone); locking also clears the clipboard immediately. In the desktop app the clipboard is handled natively, so this also works while the window is hidden or unfocused. Browsers refuse clipboard writes from unfocused tabs, so in the Python/browser mode the wipe is best-effort. Clipboard managers (Raycast, Maccy, Alfred, …) may still keep their own history.
  - In-page shortcuts: **Ctrl/Cmd+Shift+K** focuses search, **Ctrl/Cmd+Shift+L** locks the vault (available in both native and browser modes).
- **Dual Runtime & Cross-Platform Compatibility**:
  - Runs natively on **macOS (Apple Silicon & Intel)** and **Linux (x86_64)**.
  - Backed by an automated test suite verifying 100% data interop across runtimes.

---

## 🚀 Quick Start

### 1. Prebuilt Packages (Direct Download)

Installers for the latest release (**v0.6.0**) are built automatically by GitHub Actions on every `v*` tag and attached to GitHub Releases:

- **macOS (Apple Silicon / arm64)**:
  - 📀 [Nutcracker-v0.6.0-arm64.dmg](https://github.com/yourwayai/nutcracker/releases/download/v0.6.0/Nutcracker-v0.6.0-arm64.dmg) — Drag into `Applications` to install.
  - 📦 [Nutcracker-v0.6.0-arm64.zip](https://github.com/yourwayai/nutcracker/releases/download/v0.6.0/Nutcracker-v0.6.0-arm64.zip) — Portable archive.
- **Linux (x86_64)**:
  - 🐧 [nutcracker_0.6.0_amd64.deb](https://github.com/yourwayai/nutcracker/releases/download/v0.6.0/nutcracker_0.6.0_amd64.deb) — `sudo dpkg -i nutcracker_0.6.0_amd64.deb`
  - 📦 [Nutcracker-v0.6.0-linux-x86_64.tar.gz](https://github.com/yourwayai/nutcracker/releases/download/v0.6.0/Nutcracker-v0.6.0-linux-x86_64.tar.gz) — Portable binary with README and LICENSE.
- 🔐 [SHA256SUMS.txt](https://github.com/yourwayai/nutcracker/releases/download/v0.6.0/SHA256SUMS.txt) — Checksums for all release assets. Verify with `shasum -a 256 -c SHA256SUMS.txt` (macOS) or `sha256sum -c SHA256SUMS.txt` (Linux). Starting with v0.6.0, the release workflow also signs the checksum file keylessly and records the signature in the Rekor transparency log; when `SHA256SUMS.txt.sig` and `SHA256SUMS.txt.pem` are attached to the release, verify them with:
  ```bash
  cosign verify-blob \
    --certificate-identity https://github.com/yourwayai/nutcracker/.github/workflows/release.yml \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --signature SHA256SUMS.txt.sig --certificate SHA256SUMS.txt.pem SHA256SUMS.txt
  ```

> **macOS Gatekeeper note**: release builds are not yet code-signed/notarized — the release workflow signs and notarizes automatically once the `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD` and `APPLE_TEAM_ID` repository secrets are configured — so the first launch may show "Apple cannot check it for malicious software". Prefer **System Settings → Privacy & Security → Open Anyway** for this one app, after verifying the download against `SHA256SUMS.txt`. `xattr -dr com.apple.quarantine /Applications/Nutcracker.app` also works but disables Gatekeeper's check for the whole bundle, so only use it once the checksum has been verified.

### 2. Run from Source

```bash
# Clone the repository
git clone https://github.com/yourwayai/nutcracker.git
cd nutcracker

# Option A: Run via launcher script
./run.sh

# Option B: Run via Cargo directly
cargo run --release --manifest-path src-tauri/Cargo.toml

# Option C: Double-click Nutcracker.command in macOS Finder
```

> Python fallback runtime (and test suite) requires `python3 -m pip install cryptography argon2-cffi`.

### 3. First-Time Setup

1. On initial launch, set your **Master Password** (minimum 10 characters).
2. Add your API keys categorized by platform.
3. Use the search bar for fast retrieval and click **Copy** whenever you need to use an API key in your code.
4. Use the global hotkey **Ctrl/Cmd+Shift+N** or the tray icon to recall Nutcracker instantly; press **Lock** when done.

### 4. Configuration & Environment Variables

Nutcracker supports environment variables and CLI arguments for custom vault storage paths, headless CI execution, and multi-vault isolation:

| Environment Variable | CLI Option | Default | Description |
|:---|:---|:---|:---|
| `NUTCRACKER_PORT` | `--port, -p` | `17432` | Local HTTP backend port (use `0` for dynamic OS port allocation) |
| `NUTCRACKER_VAULT_FILE` | `--vault-file` | `~/.nutcracker/vault.enc` | Direct path to the encrypted vault file |
| `NUTCRACKER_VAULT_DIR` | `--vault-dir` | `~/.nutcracker` | Directory storing the vault file |
| `NUTCRACKER_NO_BROWSER` / `NUTCRACKER_HEADLESS` | `--no-browser`, `--headless` | _unset_ (Auto) | Disable auto-opening the browser. Automatically detected in headless environments (Linux without DISPLAY/WAYLAND, CI runners, or non-TTY pipes) |

All configuration variables are consistently supported across the **Tauri v2 Rust native core** and the **Python server**.

### 5. Developer CLI (v0.5)

The native binary also runs headlessly as a CLI (it exits before any GUI is created):

```bash
# List keys (never prints secret values)
nutcracker list
nutcracker list --platform OpenAI --json

# Print one key's value (platform, label or id; use --label to disambiguate)
nutcracker get GitHub
nutcracker get OpenAI --label prod

# Run a command with matching keys injected as environment variables (nothing is written to disk)
NUTCRACKER_MASTER_PASSWORD=... nutcracker run --platform openai -- python app.py

# The password can also be piped on stdin
printf '%s' "$PW" | nutcracker list --password-stdin
```

- **Environment variable names**: a label that is already a valid env key (e.g. `OPENAI_API_KEY` from a `.env` import) is used verbatim; otherwise `PLATFORM_LABEL` is generated (e.g. `GITHUB_PROD_TOKEN`), with `_2`, `_3` suffixes on collisions.
- **Reserved names are never injected**: an entry whose variable name would change how the child process or its interpreter behaves (`LD_*`, `DYLD_*`, `PATH`, `PYTHONPATH`, `NODE_OPTIONS`, `BASH_ENV`, `NUTCRACKER_*`, …) is skipped with a warning on stderr, so a crafted import file cannot turn a label into code execution. `run` also strips `NUTCRACKER_MASTER_PASSWORD` from the child's environment: the master password unlocks the whole vault and must not reach the tools you launch. Prefer `--platform` so a command only receives the keys it needs.
- **Exit codes**: `0` success, `1` runtime/auth error, `2` usage error, `3` no match, `4` ambiguous match (candidates are printed to stderr).
- **Cross-process locking**: every vault operation takes an advisory `flock` on `vault.enc.lock` (shared for CLI reads, exclusive for desktop/Python writes), so the desktop app, the Python server and the CLI can safely share one vault.

---

## 🧪 Testing & Verification

Nutcracker features an automated test suite verifying cryptographic security, API endpoints, and dual-runtime parity:

```bash
# Run comprehensive unified test suite (Python + Rust + Server API)
python3 tests/run_all.py

# Or run Rust native tests directly
cargo test --manifest-path src-tauri/Cargo.toml

# Browser end-to-end smoke tests (Playwright + headless Chromium)
python3 -m pip install playwright && python3 -m playwright install chromium
python3 tests/e2e_smoke.py
```

**Key Test Coverage (77 Test Cases: 45 Python + 32 Rust):**
- **Zero-Pollution Test Isolation**: Tests run in an isolated temporary directory with dynamic ephemeral port allocation (`find_free_port()`), guaranteeing zero collision and zero impact on your production `~/.nutcracker/vault.enc`.
- **Intelligent Headless Auto-Detection**: Validates CLI `--headless` flag and environment auto-detection across CI, non-TTY pipes, and headless servers without graphical displays.
- **Standardized API Error Codes**: Structured `{ ok: false, code: "...", error: "..." }` responses aligned across Python and Rust (`AUTH_FAILED`, `VAULT_CORRUPTED`, `VAULT_NOT_FOUND`, `ALREADY_EXISTS`, `INVALID_ARGUMENT`).
- **Adaptive Cargo Toolchain Discovery**: Automatically locates `cargo` via `$CARGO_HOME/bin`, `PATH`, `~/.cargo/bin`, XDG data dirs, `asdf`/`mise` shims, Homebrew, and `/usr/local/bin`, with clear `rustup` install guidance when absent.
- **Memory Zeroization, Fuzzing & Scale Stress Testing**: Rust native layer wipes master passwords, derived 32-byte keys, and plaintext buffers via `zeroize`; includes deterministic fuzz tests, a `cargo-fuzz` harness (`src-tauri/fuzz`), and 5,000+ entry vault rotation stress tests.
- **Cryptographic Guarantees**: Argon2id (v1.3, fixed cross-runtime vector shared by Rust and Python) and legacy PBKDF2-HMAC-SHA256 (310,000 iterations), AES-256-GCM authenticated encryption, deterministic key derivation, single-byte tampering detection, and versioned vault header parsing/validation.
- **Dual-Runtime Interoperability**: Verifies 100% data compatibility between Python and Tauri Rust native backends.
- **API Full Lifecycle**: Vault initialization (refusing to overwrite an existing vault), authentication, credential CRUD, master password migration, plain JSON export, and encrypted `.ncexport` export with passphrase verification; static assets, request validation, security headers, and serialized concurrent saves are covered too.
- **Import & KDF Migration**: `.ncexport` / Nutcracker JSON / `.env` import (platform inference, dedupe merge, replace mode, invalid input rejection) and legacy PBKDF2 vault unlock + one-click Argon2id migration are tested on both runtimes.
- **Password Tools**: Node-based unit tests for the renderer strength estimator (weak/common/sequence penalties) and CSPRNG password generator.
- **Playwright E2E Smoke Tests** (`tests/e2e_smoke.py`): real-browser coverage of vault creation, wrong-password rejection, key add/edit/copy/favorite/search, bulk delete, export/import (JSON, `.ncexport`, `.env`, merge + replace), lock button and shortcuts, idle auto-lock, and the legacy PBKDF2 → Argon2id one-click upgrade flow.

---

## 📄 License

MIT License. Designed with security and privacy in mind.
