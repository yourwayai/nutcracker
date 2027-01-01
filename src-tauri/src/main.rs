// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Condvar;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager,
};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use nutcracker::crypto::{
    decrypt_vault_blob, derive_key, derive_vault_key, encrypt, encrypt_vault_file,
    new_argon2_vault_blob, parse_vault, VaultError, NONCE_BYTES, PBKDF2_ITERS, SALT_BYTES,
    VAULT_FORMAT_LATEST,
};
use rand::RngCore;
use serde_json::Value;
use zeroize::Zeroizing;

const MIN_PASSWORD_LEN: usize = 10;
const EXPORT_FORMAT: &str = "nutcracker-encrypted-export";
const EXPORT_VERSION: u32 = 1;
/// Snapshots written before destructive rewrites (`<vault>.bak`) are deleted
/// once they are older than this. Pruned opportunistically on unlock.
const BACKUP_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

// Serializes every read-modify-write flow on the vault so concurrent Tauri
// command invocations (e.g. rapid favorite/copy updates) cannot overwrite
// each other's changes. A cross-process advisory lock (flock on
// `<vault>.lock`) is taken at the same time so CLI tools and other processes
// sharing the vault file are serialized as well.
static VAULT_LOCK: Mutex<()> = Mutex::new(());

struct VaultLockGuard {
    _mutex: MutexGuard<'static, ()>,
    _file: Option<fs::File>,
}

fn acquire_vault_file_lock() -> Option<fs::File> {
    let vault_path = get_vault_file_path().ok()?;
    let mut lock_name = vault_path.as_os_str().to_os_string();
    lock_name.push(".lock");
    let lock_path = PathBuf::from(lock_name);
    if let Some(parent) = lock_path.parent() {
        let _ = ensure_vault_dir(parent);
    }
    let file = match fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
    {
        Ok(file) => file,
        Err(e) => {
            eprintln!(
                "Warning: cannot create vault lock file {} ({e}); \
                 continuing without the cross-process lock.",
                lock_path.display()
            );
            return None;
        }
    };
    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    match file.lock() {
        Ok(()) => Some(file),
        Err(e) => {
            eprintln!(
                "Warning: cannot lock {} ({e}); continuing without the cross-process lock.",
                lock_path.display()
            );
            None
        }
    }
}

fn lock_vault() -> VaultLockGuard {
    let mutex = VAULT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let file = acquire_vault_file_lock();
    VaultLockGuard {
        _mutex: mutex,
        _file: file,
    }
}

// ── Clipboard hygiene ────────────────────────────────────────────────────────
// Every copy goes through Rust, and the timed wipe runs on a native thread: a
// `navigator.clipboard` call from the page is refused while the window is
// hidden or unfocused, which is exactly the state after the user switches to
// another app to paste the key.
const CLIPBOARD_CLEAR_AFTER: Duration = Duration::from_secs(30);

/// Pending wipe: when it is due and a hash of the copied text, so only that
/// text is wiped and a value the user copied elsewhere meanwhile is kept.
struct ClipboardWipe {
    deadline: Option<Instant>,
    fingerprint: Option<[u8; 32]>,
}

static CLIPBOARD_WIPE: Mutex<ClipboardWipe> = Mutex::new(ClipboardWipe {
    deadline: None,
    fingerprint: None,
});
static CLIPBOARD_WIPE_DUE: Condvar = Condvar::new();

fn clipboard_wipe_state() -> MutexGuard<'static, ClipboardWipe> {
    CLIPBOARD_WIPE.lock().unwrap_or_else(|e| e.into_inner())
}

fn cancel_clipboard_wipe() {
    let mut state = clipboard_wipe_state();
    state.deadline = None;
    state.fingerprint = None;
    CLIPBOARD_WIPE_DUE.notify_all();
}

/// Wipe the clipboard when it still holds the text we copied. If the clipboard
/// cannot be read, clear it anyway: never leave a key behind on a guess.
fn wipe_copied_text(app: &AppHandle, fingerprint: Option<[u8; 32]>) -> bool {
    let still_ours = match (fingerprint, app.clipboard().read_text()) {
        (Some(expected), Ok(current)) => {
            let current: [u8; 32] = Sha256::digest(current.as_bytes()).into();
            current == expected
        }
        _ => true,
    };
    if still_ours {
        app.clipboard().clear().is_ok()
    } else {
        true
    }
}

fn spawn_clipboard_watcher(app: AppHandle) {
    std::thread::spawn(move || {
        let mut state = clipboard_wipe_state();
        loop {
            let Some(deadline) = state.deadline else {
                state = CLIPBOARD_WIPE_DUE
                    .wait(state)
                    .unwrap_or_else(|e| e.into_inner());
                continue;
            };
            let now = Instant::now();
            if deadline <= now {
                let fingerprint = state.fingerprint.take();
                state.deadline = None;
                drop(state);
                let _ = wipe_copied_text(&app, fingerprint);
                state = clipboard_wipe_state();
            } else {
                state = CLIPBOARD_WIPE_DUE
                    .wait_timeout(state, deadline - now)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
        }
    });
}

/// Wipe the clipboard unconditionally and tell the renderer to drop the master
/// password and decrypted data. Every native lock path (tray, hotkey, close,
/// screen lock, wake from sleep) goes through here.
fn lock_vault_now(app: &AppHandle) {
    cancel_clipboard_wipe();
    let _ = app.clipboard().clear();
    let _ = app.emit(LOCK_EVENT, ());
}

#[tauri::command]
fn copy_to_clipboard(app: AppHandle, text: String) -> Result<(), VaultError> {
    let text = Zeroizing::new(text);
    app.clipboard()
        .write_text(text.as_str())
        .map_err(|e| VaultError::internal(e.to_string()))?;
    let mut state = clipboard_wipe_state();
    state.deadline = Some(Instant::now() + CLIPBOARD_CLEAR_AFTER);
    state.fingerprint = Some(Sha256::digest(text.as_bytes()).into());
    CLIPBOARD_WIPE_DUE.notify_all();
    Ok(())
}

#[tauri::command]
fn clear_clipboard(app: AppHandle) -> Result<(), VaultError> {
    cancel_clipboard_wipe();
    app.clipboard()
        .clear()
        .map_err(|e| VaultError::internal(e.to_string()))
}

fn build_encrypted_export(payload: &str, passphrase: &str) -> Result<String, VaultError> {
    let mut salt = [0u8; SALT_BYTES];
    rand::thread_rng().fill_bytes(&mut salt);
    let key = derive_key(passphrase, &salt);
    let blob = encrypt(payload, &key)?;
    let (nonce, ciphertext) = blob.split_at(NONCE_BYTES);
    let envelope = serde_json::json!({
        "format": EXPORT_FORMAT,
        "version": EXPORT_VERSION,
        "kdf": "pbkdf2-sha256",
        "iterations": PBKDF2_ITERS,
        "cipher": "aes-256-gcm",
        "salt": BASE64.encode(salt),
        "nonce": BASE64.encode(nonce),
        "ciphertext": BASE64.encode(ciphertext),
    });
    serde_json::to_string_pretty(&envelope).map_err(|e| VaultError::internal(e.to_string()))
}

fn get_vault_file_path() -> Result<PathBuf, VaultError> {
    if let Ok(file_path) = std::env::var("NUTCRACKER_VAULT_FILE") {
        let trimmed = file_path.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Ok(dir_path) = std::env::var("NUTCRACKER_VAULT_DIR") {
        let trimmed = dir_path.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join("vault.enc"));
        }
    }
    dirs::home_dir()
        .map(|h| h.join(".nutcracker").join("vault.enc"))
        .ok_or_else(|| VaultError::internal("Could not determine user home directory"))
}

/// The one vault directory whose permissions are ours to tighten even when it
/// already existed (e.g. created by an older version or by a umask).
fn is_default_vault_dir(dir: &Path) -> bool {
    dirs::home_dir().is_some_and(|h| h.join(".nutcracker") == dir)
}

/// Create `dir` if needed and make it owner-only when it is ours to tighten:
/// either created just now, or the default ~/.nutcracker. A user-chosen
/// NUTCRACKER_VAULT_FILE / _DIR may point at a shared or synced folder whose
/// permissions are not ours to change.
fn ensure_vault_dir(dir: &Path) -> std::io::Result<()> {
    let created = !dir.exists();
    fs::create_dir_all(dir)?;
    if created || is_default_vault_dir(dir) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_vault_file_to(vault_path: &Path, blob: &[u8], exclusive: bool) -> Result<(), VaultError> {
    if let Some(parent) = vault_path.parent() {
        ensure_vault_dir(parent).map_err(|e| VaultError::internal(e.to_string()))?;
    }

    let tmp_path = vault_path.with_extension(format!("tmp.{}", rand::random::<u32>()));
    // Create the temp file with owner-only 0600 permissions from the start so
    // there is no window where another user could read the encrypted bytes.
    let write_result = (|| -> Result<(), VaultError> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| VaultError::internal(e.to_string()))?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        file.write_all(blob)
            .map_err(|e| VaultError::internal(e.to_string()))?;
        file.sync_all()
            .map_err(|e| VaultError::internal(e.to_string()))?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if exclusive {
        // Atomic create-if-absent: hard_link fails with AlreadyExists if
        // another process created the vault in the meantime.
        match fs::hard_link(&tmp_path, vault_path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                return Err(VaultError::already_exists(
                    "Vault already exists. Unlock it instead of creating a new one.",
                ));
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(VaultError::internal(e.to_string()));
            }
        }
    }
    if let Err(e) = fs::rename(&tmp_path, vault_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::internal(e.to_string()));
    }
    Ok(())
}

fn write_vault_file(blob: &[u8]) -> Result<(), VaultError> {
    let vault_path = get_vault_file_path()?;
    write_vault_file_to(&vault_path, blob, false)
}

fn backup_path(vault_path: &Path) -> PathBuf {
    let mut bak_name = vault_path.as_os_str().to_os_string();
    bak_name.push(".bak");
    PathBuf::from(bak_name)
}

/// Best-effort 0600 snapshot of the current vault (`<vault>.bak`) taken before
/// a destructive rewrite such as a password change, KDF migration or
/// replace-mode import.
fn backup_vault_file(vault_path: &Path) -> Result<(), VaultError> {
    if !vault_path.exists() {
        return Ok(());
    }
    let raw = fs::read(vault_path).map_err(|e| VaultError::internal(e.to_string()))?;
    write_vault_file_to(&backup_path(vault_path), &raw, false)
}

/// Replace the pre-rewrite snapshot with the freshly written vault once the
/// master password or KDF has changed, so `<vault>.bak` never outlives the
/// credentials it was encrypted with: a superseded password or the legacy KDF
/// must not keep unlocking a copy of the data. The snapshot is deleted instead
/// if it cannot be rewritten.
fn retire_backup_file(vault_path: &Path, blob: &[u8]) {
    let bak = backup_path(vault_path);
    if write_vault_file_to(&bak, blob, false).is_err() {
        let _ = fs::remove_file(&bak);
    }
}

/// Best-effort removal of an expired snapshot; called on unlock.
fn prune_expired_backup(vault_path: &Path) {
    let bak = backup_path(vault_path);
    let expired = fs::symlink_metadata(&bak)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(|age| age > BACKUP_MAX_AGE);
    if expired {
        let _ = fs::remove_file(&bak);
    }
}

#[tauri::command]
fn vault_exists() -> bool {
    get_vault_file_path().map(|p| p.exists()).unwrap_or(false)
}

#[tauri::command]
fn create_vault(password: String) -> Result<(), VaultError> {
    let _guard = lock_vault();
    let password = Zeroizing::new(password);
    if password.is_empty() {
        return Err(VaultError::invalid_argument("Password required"));
    }
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(VaultError::invalid_argument(format!(
            "Password must be at least {MIN_PASSWORD_LEN} characters."
        )));
    }
    let vault_path = get_vault_file_path()?;
    if vault_path.exists() {
        return Err(VaultError::already_exists(
            "Vault already exists. Unlock it instead of creating a new one.",
        ));
    }
    let empty_payload = Zeroizing::new(serde_json::json!({ "entries": [] }).to_string());
    let full_blob = new_argon2_vault_blob(&password, &empty_payload)?;
    write_vault_file_to(&vault_path, &full_blob, true)
}

#[tauri::command]
fn unlock_vault(password: String) -> Result<Value, VaultError> {
    let _guard = lock_vault();
    let password = Zeroizing::new(password);
    if password.is_empty() {
        return Err(VaultError::invalid_argument("Password required"));
    }
    let vault_path = get_vault_file_path()?;
    if !vault_path.exists() {
        return Err(VaultError::not_found("Vault file not found."));
    }
    prune_expired_backup(&vault_path);
    let raw = fs::read(&vault_path).map_err(|e| VaultError::internal(e.to_string()))?;
    let parsed = parse_vault(&raw)?;
    let key = derive_vault_key(&password, &parsed)?;
    let text = Zeroizing::new(decrypt_vault_blob(&parsed, &key)?);

    serde_json::from_str(&text)
        .map_err(|e| VaultError::corrupted(format!("Failed to parse vault JSON: {}", e)))
}

#[tauri::command]
fn save_vault(password: String, data: Value) -> Result<(), VaultError> {
    let _guard = lock_vault();
    let password = Zeroizing::new(password);
    if password.is_empty() {
        return Err(VaultError::invalid_argument("Password required"));
    }
    let vault_path = get_vault_file_path()?;
    if !vault_path.exists() {
        return Err(VaultError::not_found("Vault file not found."));
    }
    let raw = fs::read(&vault_path).map_err(|e| VaultError::internal(e.to_string()))?;
    let parsed = parse_vault(&raw)?;
    let key = derive_vault_key(&password, &parsed)?;
    // Verify the supplied password against the existing ciphertext before
    // overwriting; otherwise a wrong password would silently re-key the vault
    // and permanently lock the user out.
    let _ = Zeroizing::new(
        decrypt_vault_blob(&parsed, &key)
            .map_err(|_| VaultError::auth_failed("Wrong master password."))?,
    );
    let payload = Zeroizing::new(
        serde_json::to_string(&data).map_err(|e| VaultError::internal(e.to_string()))?,
    );
    // Argon2id vaults are written in the latest format (a v2 file is upgraded
    // here); legacy PBKDF2 vaults keep their format until an explicit upgrade.
    write_vault_file(&encrypt_vault_file(&parsed, &key, &payload)?)
}

#[tauri::command]
fn change_password(old_password: String, new_password: String) -> Result<(), VaultError> {
    let _guard = lock_vault();
    let old_password = Zeroizing::new(old_password);
    let new_password = Zeroizing::new(new_password);
    if old_password.is_empty() || new_password.is_empty() {
        return Err(VaultError::invalid_argument(
            "Both old and new passwords are required.",
        ));
    }
    if new_password.chars().count() < MIN_PASSWORD_LEN {
        return Err(VaultError::invalid_argument(format!(
            "New password must be at least {MIN_PASSWORD_LEN} characters."
        )));
    }
    let vault_path = get_vault_file_path()?;
    if !vault_path.exists() {
        return Err(VaultError::not_found("Vault file not found."));
    }
    let raw = fs::read(&vault_path).map_err(|e| VaultError::internal(e.to_string()))?;
    let parsed = parse_vault(&raw)?;
    let old_key = derive_vault_key(&old_password, &parsed)?;
    let text = Zeroizing::new(
        decrypt_vault_blob(&parsed, &old_key)
            .map_err(|_| VaultError::auth_failed("Wrong current password."))?,
    );

    // Changing the password always writes the latest Argon2id vault format.
    let full_blob = new_argon2_vault_blob(&new_password, &text)?;
    backup_vault_file(&vault_path)?;
    write_vault_file(&full_blob)?;
    // The snapshot was encrypted with the old password: replace it.
    retire_backup_file(&vault_path, &full_blob);
    Ok(())
}

#[tauri::command]
fn export_vault(
    password: String,
    path: Option<String>,
    encrypted: Option<bool>,
    passphrase: Option<String>,
) -> Result<(), VaultError> {
    let _guard = lock_vault();
    let password = Zeroizing::new(password);
    let passphrase = Zeroizing::new(passphrase.unwrap_or_default());
    let encrypted = encrypted.unwrap_or(false);
    if password.is_empty() {
        return Err(VaultError::invalid_argument("Password required"));
    }
    if !passphrase.is_empty() && passphrase.chars().count() < MIN_PASSWORD_LEN {
        return Err(VaultError::invalid_argument(format!(
            "Export passphrase must be at least {MIN_PASSWORD_LEN} characters."
        )));
    }
    let vault_path = get_vault_file_path()?;
    if !vault_path.exists() {
        return Err(VaultError::not_found("Vault file not found."));
    }
    let raw = fs::read(&vault_path).map_err(|e| VaultError::internal(e.to_string()))?;
    let parsed = parse_vault(&raw)?;
    let key = derive_vault_key(&password, &parsed)?;
    let text = Zeroizing::new(
        decrypt_vault_blob(&parsed, &key)
            .map_err(|_| VaultError::auth_failed("Wrong master password."))?,
    );

    // A blank passphrase reuses the already-verified master password.
    let output = if encrypted {
        let export_pass = if passphrase.is_empty() {
            password.clone()
        } else {
            passphrase.clone()
        };
        Zeroizing::new(build_encrypted_export(&text, &export_pass)?)
    } else {
        text
    };

    let default_name = if encrypted {
        "nutcracker-export.ncexport"
    } else {
        "nutcracker-export.json"
    };
    let target_path = match path {
        Some(p) if !p.trim().is_empty() => {
            if let Some(stripped) = p.strip_prefix("~/") {
                match dirs::home_dir() {
                    Some(h) => h.join(stripped),
                    None => PathBuf::from(p),
                }
            } else {
                PathBuf::from(p)
            }
        }
        _ => dirs::home_dir()
            .map(|h| h.join(default_name))
            .unwrap_or_else(|| PathBuf::from(default_name)),
    };

    if let Some(parent) = target_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    // Exports hold either raw API keys or an encrypted payload: create with
    // owner-only 0600 permissions and tighten any pre-existing file first.
    // O_NOFOLLOW refuses a symbolic link planted at the export path, which
    // would otherwise redirect the (partly attacker-influenced) export onto
    // any file this process can write.
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&target_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                VaultError::invalid_argument(
                    "Export path is a symbolic link; choose a regular file path.",
                )
            } else {
                VaultError::internal(e.to_string())
            }
        })?;
    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    file.write_all(output.as_bytes())
        .map_err(|e| VaultError::internal(e.to_string()))?;
    Ok(())
}

#[tauri::command]
fn import_vault(
    password: String,
    payload: String,
    mode: Option<String>,
    passphrase: Option<String>,
) -> Result<Value, VaultError> {
    let _guard = lock_vault();
    let password = Zeroizing::new(password);
    let passphrase = Zeroizing::new(passphrase.unwrap_or_default());
    let mode = mode.unwrap_or_else(|| "merge".to_string());
    if password.is_empty() {
        return Err(VaultError::invalid_argument("Password required"));
    }
    if mode != "merge" && mode != "replace" {
        return Err(VaultError::invalid_argument(
            "Import mode must be \"merge\" or \"replace\".",
        ));
    }
    let vault_path = get_vault_file_path()?;
    if !vault_path.exists() {
        return Err(VaultError::not_found("Vault file not found."));
    }
    let raw = fs::read(&vault_path).map_err(|e| VaultError::internal(e.to_string()))?;
    let parsed = parse_vault(&raw)?;
    let key = derive_vault_key(&password, &parsed)?;
    let text = Zeroizing::new(
        decrypt_vault_blob(&parsed, &key)
            .map_err(|_| VaultError::auth_failed("Wrong master password."))?,
    );
    let mut current: Value = serde_json::from_str(&text)
        .map_err(|e| VaultError::corrupted(format!("Failed to parse vault JSON: {}", e)))?;
    let existing = current
        .get("entries")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let (format, imported, invalid) =
        nutcracker::import::parse_import(&payload, &password, &passphrase)?;
    let (entries, imported_count, duplicates) =
        nutcracker::import::apply_import(&existing, imported, &mode);

    if let Some(obj) = current.as_object_mut() {
        obj.insert("entries".to_string(), Value::Array(entries.clone()));
    } else {
        return Err(VaultError::corrupted("Corrupted vault payload."));
    }
    let payload_json = Zeroizing::new(
        serde_json::to_string(&current).map_err(|e| VaultError::internal(e.to_string()))?,
    );
    if mode == "replace" {
        backup_vault_file(&vault_path)?;
    }
    write_vault_file(&encrypt_vault_file(&parsed, &key, &payload_json)?)?;

    Ok(serde_json::json!({
        "ok": true,
        "format": format,
        "mode": mode,
        "imported": imported_count,
        "skipped": duplicates + invalid,
        "total": entries.len(),
    }))
}

#[tauri::command]
fn migrate_vault(password: String) -> Result<Value, VaultError> {
    let _guard = lock_vault();
    let password = Zeroizing::new(password);
    if password.is_empty() {
        return Err(VaultError::invalid_argument("Password required"));
    }
    let vault_path = get_vault_file_path()?;
    if !vault_path.exists() {
        return Err(VaultError::not_found("Vault file not found."));
    }
    let raw = fs::read(&vault_path).map_err(|e| VaultError::internal(e.to_string()))?;
    let parsed = parse_vault(&raw)?;
    if parsed.version == VAULT_FORMAT_LATEST {
        return Ok(serde_json::json!({
            "ok": true, "migrated": false, "kdf": parsed.kdf, "format": VAULT_FORMAT_LATEST
        }));
    }
    let old_key = derive_vault_key(&password, &parsed)?;
    let text = Zeroizing::new(
        decrypt_vault_blob(&parsed, &old_key)
            .map_err(|_| VaultError::auth_failed("Wrong master password."))?,
    );
    let full_blob = new_argon2_vault_blob(&password, &text)?;
    backup_vault_file(&vault_path)?;
    write_vault_file(&full_blob)?;
    // The snapshot still uses the previous KDF or format: replace it.
    retire_backup_file(&vault_path, &full_blob);
    Ok(serde_json::json!({
        "ok": true, "migrated": true, "kdf": "argon2id", "format": VAULT_FORMAT_LATEST
    }))
}

/// Format version and KDF of the on-disk vault, without deriving a key.
fn read_vault_format() -> Result<(u8, &'static str), VaultError> {
    let _guard = lock_vault();
    let vault_path = get_vault_file_path()?;
    if !vault_path.exists() {
        return Err(VaultError::not_found("Vault file not found."));
    }
    let raw = fs::read(&vault_path).map_err(|e| VaultError::internal(e.to_string()))?;
    let parsed = parse_vault(&raw)?;
    Ok((parsed.version, parsed.kdf))
}

/// KDF name of the on-disk vault ("argon2id" or "pbkdf2-sha256").
#[tauri::command]
fn vault_kdf() -> Result<String, VaultError> {
    Ok(read_vault_format()?.1.to_string())
}

/// Format version of the on-disk vault (1 = legacy PBKDF2, 2 = header not yet
/// authenticated, 3 = current). The UI offers an upgrade below `VAULT_FORMAT_LATEST`.
#[tauri::command]
fn vault_format() -> Result<u8, VaultError> {
    Ok(read_vault_format()?.0)
}

#[tauri::command]
fn get_vault_path() -> String {
    get_vault_file_path()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "Unknown".to_string())
}

const GLOBAL_HOTKEY: &str = "CommandOrControl+Shift+N";
const LOCK_EVENT: &str = "nutcracker://lock";
const LOCK_MONITOR_TICK: Duration = Duration::from_secs(5);
const SLEEP_GAP_THRESHOLD_MS: i64 = 5_000;

fn unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Wall-clock time keeps advancing while the machine is suspended, monotonic
/// time does not. A large positive gap between the two means we just woke up.
fn detect_sleep_gap(wall_delta_ms: i64, mono_delta_ms: i64, threshold_ms: i64) -> bool {
    wall_delta_ms - mono_delta_ms > threshold_ms
}

#[cfg(target_os = "macos")]
fn is_screen_locked() -> bool {
    std::process::Command::new("ioreg")
        .args(["-n", "Root", "-d1", "-w0"])
        .output()
        .map(|out| {
            String::from_utf8_lossy(&out.stdout).contains("\"CGSSessionScreenIsLocked\" = Yes")
        })
        .unwrap_or(false)
}

#[cfg(not(target_os = "macos"))]
fn is_screen_locked() -> bool {
    false
}

/// Background watcher that locks the vault when the OS screen locks or the
/// machine wakes from sleep/suspend.
fn spawn_lock_monitor(app: AppHandle) {
    std::thread::spawn(move || {
        let mut last_wall = unix_millis();
        let mut last_mono = Instant::now();
        let mut was_locked = is_screen_locked();
        loop {
            std::thread::sleep(LOCK_MONITOR_TICK);
            let wall_now = unix_millis();
            let mono_now = Instant::now();
            let wall_delta = wall_now - last_wall;
            let mono_delta = mono_now.duration_since(last_mono).as_millis() as i64;
            let slept = detect_sleep_gap(wall_delta, mono_delta, SLEEP_GAP_THRESHOLD_MS);
            last_wall = wall_now;
            last_mono = mono_now;

            // Screen-lock polling spawns `ioreg`, so only pay for it while the
            // window is actually visible; when hidden the renderer has already
            // locked the vault. Sleep/wake detection keeps running always.
            let window_visible = app
                .get_webview_window("main")
                .map(|w| w.is_visible().unwrap_or(false))
                .unwrap_or(false);
            let locked_now = window_visible && is_screen_locked();
            let screen_locked = locked_now && !was_locked;
            was_locked = locked_now;

            if slept || screen_locked {
                lock_vault_now(&app);
            }
        }
    });
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn hide_main_window(app: &AppHandle) {
    // Wipe the clipboard and have the renderer drop the master password before
    // the window disappears.
    lock_vault_now(app);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
}

fn toggle_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        if window.is_visible().unwrap_or(false) {
            hide_main_window(app);
        } else {
            show_main_window(app);
        }
    }
}

fn create_tray(app: &AppHandle) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "Show / Hide", true, None::<&str>)?;
    let lock_item = MenuItem::with_id(app, "lock", "Lock Vault", true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &lock_item, &separator, &quit_item])?;
    let Some(icon) = app.default_window_icon().cloned() else {
        return Ok(());
    };

    let tray = TrayIconBuilder::with_id("main")
        .icon(icon)
        .menu(&menu)
        // Left click toggles the window; right click opens the menu.
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                toggle_main_window(tray.app_handle());
            }
        })
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => toggle_main_window(app),
            "lock" => {
                lock_vault_now(app);
                show_main_window(app);
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .build(app)?;
    // Keep the tray icon alive for the lifetime of the app.
    app.manage(tray);
    Ok(())
}

fn main() {
    // Developer CLI: `nutcracker list|get|run ...` runs headlessly and exits
    // before any GUI initialization.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = nutcracker::cli::maybe_run(&args) {
        std::process::exit(code);
    }
    tauri::Builder::default()
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state == ShortcutState::Pressed {
                        toggle_main_window(app);
                    }
                })
                .build(),
        )
        .plugin(tauri_plugin_clipboard_manager::init())
        .setup(|app| {
            create_tray(app.handle())?;
            spawn_clipboard_watcher(app.handle().clone());
            // Register the hotkey at runtime so a conflict (or a platform such
            // as Wayland that forbids global shortcuts) only logs a warning
            // instead of aborting startup. The tray icon keeps working.
            if let Err(e) = app.global_shortcut().register(GLOBAL_HOTKEY) {
                eprintln!(
                    "Warning: failed to register global shortcut {GLOBAL_HOTKEY}: {e}. \
                     Use the tray icon to show/hide the window instead."
                );
            }
            spawn_lock_monitor(app.handle().clone());
            if let Some(window) = app.get_webview_window("main") {
                let close_window = window.clone();
                window.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        api.prevent_close();
                        lock_vault_now(close_window.app_handle());
                        let _ = close_window.hide();
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            vault_exists,
            create_vault,
            unlock_vault,
            save_vault,
            change_password,
            export_vault,
            import_vault,
            migrate_vault,
            vault_kdf,
            vault_format,
            get_vault_path,
            copy_to_clipboard,
            clear_clipboard,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use nutcracker::crypto::decrypt;
    use std::sync::{Mutex, MutexGuard};

    // Serializes tests that mutate process-wide NUTCRACKER_* env vars.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn lock_env() -> MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn test_vault_path_env_overrides() {
        let _guard = lock_env();
        let original_file = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        let original_dir = std::env::var("NUTCRACKER_VAULT_DIR").ok();

        // 1. Test NUTCRACKER_VAULT_FILE override
        std::env::set_var("NUTCRACKER_VAULT_FILE", "/tmp/custom_test_vault/test.enc");
        assert_eq!(
            get_vault_file_path().unwrap(),
            PathBuf::from("/tmp/custom_test_vault/test.enc")
        );

        // 2. Test NUTCRACKER_VAULT_DIR override when file not set
        std::env::remove_var("NUTCRACKER_VAULT_FILE");
        std::env::set_var("NUTCRACKER_VAULT_DIR", "/tmp/custom_test_dir");
        assert_eq!(
            get_vault_file_path().unwrap(),
            PathBuf::from("/tmp/custom_test_dir/vault.enc")
        );

        // Restore original environment
        if let Some(val) = original_file {
            std::env::set_var("NUTCRACKER_VAULT_FILE", val);
        } else {
            std::env::remove_var("NUTCRACKER_VAULT_FILE");
        }
        if let Some(val) = original_dir {
            std::env::set_var("NUTCRACKER_VAULT_DIR", val);
        } else {
            std::env::remove_var("NUTCRACKER_VAULT_DIR");
        }
    }

    #[test]
    fn test_large_vault_5000_entries_reencryption_and_atomic_write() {
        let temp_dir =
            std::env::temp_dir().join(format!("nutcracker_rust_stress_{}", rand::random::<u32>()));
        let vault_path = temp_dir.join("vault.enc");

        // Build 5,200 synthetic API key entries
        let entries: Vec<Value> = (0..5200)
            .map(|i| {
                serde_json::json!({
                    "id": format!("entry_{:04}", i),
                    "title": format!("Test Key #{:04}", i),
                    "key": format!("test-sk-synthetic-{:04}-abcdef1234567890", i),
                    "category": if i % 2 == 0 { "OpenAI" } else { "Anthropic" },
                    "notes": format!("Synthetic stress item {}", i)
                })
            })
            .collect();
        let initial_payload = Zeroizing::new(serde_json::json!({ "entries": entries }).to_string());

        // Initial encrypt + atomic write
        let mut salt1 = [0u8; SALT_BYTES];
        rand::thread_rng().fill_bytes(&mut salt1);
        let key1 = derive_key("StressOldPassword2026!", &salt1);
        let enc1 = encrypt(&initial_payload, &key1).unwrap();
        let mut blob1 = Vec::with_capacity(SALT_BYTES + enc1.len());
        blob1.extend_from_slice(&salt1);
        blob1.extend_from_slice(&enc1);
        write_vault_file_to(&vault_path, &blob1, false).expect("Initial atomic write failed");

        // Verify POSIX 0600 permission and no leftover .tmp files
        let mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Simulate master password rotation (decrypt + re-encrypt + atomic swap)
        let raw = fs::read(&vault_path).unwrap();
        let (read_salt1, read_blob1) = raw.split_at(SALT_BYTES);
        let dec_key1 = derive_key("StressOldPassword2026!", read_salt1);
        let decrypted_text = Zeroizing::new(decrypt(read_blob1, &dec_key1).unwrap());

        let mut salt2 = [0u8; SALT_BYTES];
        rand::thread_rng().fill_bytes(&mut salt2);
        let key2 = derive_key("StressNewPassword2026!", &salt2);
        let enc2 = encrypt(&decrypted_text, &key2).unwrap();
        let mut blob2 = Vec::with_capacity(SALT_BYTES + enc2.len());
        blob2.extend_from_slice(&salt2);
        blob2.extend_from_slice(&enc2);
        write_vault_file_to(&vault_path, &blob2, false).expect("Rotation atomic write failed");

        // Ensure no temporary files remain in temp_dir
        let leftover_tmps: Vec<_> = fs::read_dir(&temp_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftover_tmps.is_empty(), "Found leftover tmp files");

        // Verify rotated vault decrypts cleanly with new password and preserves all 5,200 entries
        let raw2 = fs::read(&vault_path).unwrap();
        let (read_salt2, read_blob2) = raw2.split_at(SALT_BYTES);
        let dec_key2 = derive_key("StressNewPassword2026!", read_salt2);
        let final_text = Zeroizing::new(decrypt(read_blob2, &dec_key2).unwrap());
        let parsed: Value = serde_json::from_str(&final_text).unwrap();
        let parsed_entries = parsed["entries"].as_array().unwrap();
        assert_eq!(parsed_entries.len(), 5200);
        assert_eq!(parsed_entries[0]["id"], "entry_0000");
        assert_eq!(parsed_entries[5199]["id"], "entry_5199");

        // Old password must fail on rotated vault
        let wrong_key = derive_key("StressOldPassword2026!", read_salt2);
        assert!(decrypt(read_blob2, &wrong_key).is_err());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_tauri_command_lifecycle_and_export_permissions() {
        let _guard = lock_env();
        let original_file = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        let original_dir = std::env::var("NUTCRACKER_VAULT_DIR").ok();

        let temp_dir =
            std::env::temp_dir().join(format!("nutcracker_cmd_test_{}", rand::random::<u32>()));
        let vault_path = temp_dir.join("vault.enc");
        std::env::set_var("NUTCRACKER_VAULT_FILE", &vault_path);

        // create_vault rejects short passwords
        let short_err = create_vault("short".to_string()).unwrap_err();
        assert_eq!(short_err.code(), "INVALID_ARGUMENT");

        // create + unlock
        create_vault("CommandPass123!".to_string()).expect("create_vault failed");
        assert!(vault_exists());
        // create_vault must never overwrite an existing vault
        assert_eq!(
            create_vault("AnotherPass456!".to_string())
                .unwrap_err()
                .code(),
            "ALREADY_EXISTS"
        );
        assert_eq!(
            unlock_vault("AnotherPass456!".to_string())
                .unwrap_err()
                .code(),
            "AUTH_FAILED"
        );
        assert_eq!(
            unlock_vault("WrongPass123!".to_string())
                .unwrap_err()
                .code(),
            "AUTH_FAILED"
        );
        let data = unlock_vault("CommandPass123!".to_string()).expect("unlock failed");
        assert_eq!(data["entries"].as_array().unwrap().len(), 0);

        // save_vault rejects wrong password and leaves the vault intact
        let new_data = serde_json::json!({
            "entries": [{"id": "1", "platform": "OpenAI", "value": "sk-test"}]
        });
        assert_eq!(
            save_vault("WrongPass123!".to_string(), new_data.clone())
                .unwrap_err()
                .code(),
            "AUTH_FAILED"
        );
        assert_eq!(
            unlock_vault("CommandPass123!".to_string()).unwrap()["entries"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        save_vault("CommandPass123!".to_string(), new_data.clone()).expect("save failed");
        let saved = unlock_vault("CommandPass123!".to_string()).unwrap();
        assert_eq!(saved["entries"][0]["value"], "sk-test");

        // change_password validation and rotation
        assert_eq!(
            change_password(
                "WrongPass123!".to_string(),
                "NewCommandPass456!".to_string()
            )
            .unwrap_err()
            .code(),
            "AUTH_FAILED"
        );
        assert_eq!(
            change_password("CommandPass123!".to_string(), "short".to_string())
                .unwrap_err()
                .code(),
            "INVALID_ARGUMENT"
        );
        change_password(
            "CommandPass123!".to_string(),
            "NewCommandPass456!".to_string(),
        )
        .expect("change_password failed");
        assert_eq!(
            unlock_vault("CommandPass123!".to_string())
                .unwrap_err()
                .code(),
            "AUTH_FAILED"
        );
        assert_eq!(
            unlock_vault("NewCommandPass456!".to_string()).unwrap()["entries"][0]["id"],
            "1"
        );

        // export_vault writes plaintext with 0600 permissions
        let export_path = temp_dir.join("export.json");
        let export_arg = Some(export_path.to_string_lossy().to_string());
        assert_eq!(
            export_vault("WrongPass123!".to_string(), export_arg.clone(), None, None)
                .unwrap_err()
                .code(),
            "AUTH_FAILED"
        );
        export_vault("NewCommandPass456!".to_string(), export_arg, None, None)
            .expect("export failed");
        let export_mode = fs::metadata(&export_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(export_mode, 0o600);
        let exported = fs::read_to_string(&export_path).unwrap();
        assert!(exported.contains("sk-test"));

        // vault file remains 0600
        let vault_mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(vault_mode, 0o600);

        // restore env & cleanup
        match original_file {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_FILE", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_FILE"),
        }
        match original_dir {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_DIR", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_DIR"),
        }
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_v2_vault_is_upgraded_on_save_and_migrate() {
        use nutcracker::crypto::{
            derive_key_argon2, vault_header, ARGON2_M_COST, ARGON2_M_MIN, ARGON2_P_COST,
            ARGON2_T_COST, VAULT_FORMAT_V2,
        };
        let _guard = lock_env();
        let original_file = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        let original_dir = std::env::var("NUTCRACKER_VAULT_DIR").ok();
        let temp_dir =
            std::env::temp_dir().join(format!("nutcracker_v2_test_{}", rand::random::<u32>()));
        let vault_path = temp_dir.join("vault.enc");
        std::env::set_var("NUTCRACKER_VAULT_FILE", &vault_path);
        let pw = "UpgradePass123!".to_string();

        // A genuine v2 file: identical header layout, blob without AAD.
        let salt = [0x31u8; SALT_BYTES];
        let key =
            derive_key_argon2(&pw, &salt, ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST).unwrap();
        let mut v2 = vault_header(
            VAULT_FORMAT_V2,
            ARGON2_M_COST,
            ARGON2_T_COST,
            ARGON2_P_COST,
            &salt,
        );
        v2.extend(encrypt(r#"{"entries":[]}"#, &key).unwrap());
        write_vault_file_to(&vault_path, &v2, false).unwrap();
        assert_eq!(vault_kdf().unwrap(), "argon2id");
        assert_eq!(vault_format().unwrap(), VAULT_FORMAT_V2);
        assert!(unlock_vault(pw.clone()).is_ok());

        // A plain save upgrades the file to v3 under the same key and salt.
        save_vault(
            pw.clone(),
            serde_json::json!({"entries": [{"id": "1", "platform": "OpenAI", "value": "sk-up"}]}),
        )
        .unwrap();
        let upgraded = fs::read(&vault_path).unwrap();
        assert_eq!(upgraded[4], VAULT_FORMAT_LATEST);
        assert_eq!(&upgraded[20..52], &salt[..]);
        assert_eq!(vault_format().unwrap(), VAULT_FORMAT_LATEST);
        let upgraded_parsed = parse_vault(&upgraded).unwrap();
        assert!(decrypt_vault_blob(&upgraded_parsed, &key)
            .unwrap()
            .contains("sk-up"));
        // The upgraded header is authenticated: weakening the Argon2id
        // parameters is now rejected instead of silently honoured.
        let mut downgraded = upgraded.clone();
        downgraded[8..12].copy_from_slice(&ARGON2_M_MIN.to_be_bytes());
        write_vault_file_to(&vault_path, &downgraded, false).unwrap();
        assert_eq!(unlock_vault(pw.clone()).unwrap_err().code(), "AUTH_FAILED");

        // migrate_vault also upgrades a v2 file that was never saved.
        write_vault_file_to(&vault_path, &v2, false).unwrap();
        let res = migrate_vault(pw.clone()).unwrap();
        assert_eq!(res["migrated"], true);
        assert_eq!(res["format"], VAULT_FORMAT_LATEST);
        assert_eq!(vault_format().unwrap(), VAULT_FORMAT_LATEST);
        assert!(unlock_vault(pw.clone()).is_ok());
        let again = migrate_vault(pw).unwrap();
        assert_eq!(again["migrated"], false);

        match original_file {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_FILE", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_FILE"),
        }
        match original_dir {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_DIR", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_DIR"),
        }
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_export_refuses_symlink_and_keeps_custom_dir_permissions() {
        let _guard = lock_env();
        let original_file = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        let original_dir = std::env::var("NUTCRACKER_VAULT_DIR").ok();
        let temp_dir =
            std::env::temp_dir().join(format!("nutcracker_export_link_{}", rand::random::<u32>()));
        fs::create_dir_all(&temp_dir).unwrap();
        let pw = "LinkPass123!".to_string();

        // A symlink planted at the export path is refused and its target untouched.
        std::env::set_var("NUTCRACKER_VAULT_FILE", temp_dir.join("vault.enc"));
        create_vault(pw.clone()).unwrap();
        let real = temp_dir.join("real-target.json");
        fs::write(&real, "keep me").unwrap();
        let link = temp_dir.join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = export_vault(
            pw.clone(),
            Some(link.to_string_lossy().to_string()),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(err.code(), "INVALID_ARGUMENT");
        assert!(err.message().contains("symbolic link"), "{err}");
        assert_eq!(fs::read_to_string(&real).unwrap(), "keep me");
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());

        // A pre-existing user-chosen directory keeps its permissions ...
        let custom = temp_dir.join("custom");
        fs::create_dir(&custom).unwrap();
        fs::set_permissions(&custom, fs::Permissions::from_mode(0o755)).unwrap();
        std::env::set_var("NUTCRACKER_VAULT_FILE", custom.join("vault.enc"));
        create_vault(pw).unwrap();
        assert_eq!(
            fs::metadata(&custom).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(custom.join("vault.enc"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // ... while a directory created for the vault is owner-only.
        let fresh = temp_dir.join("fresh");
        std::env::set_var("NUTCRACKER_VAULT_FILE", fresh.join("vault.enc"));
        create_vault("FreshPass123!".to_string()).unwrap();
        assert_eq!(
            fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o700
        );

        match original_file {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_FILE", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_FILE"),
        }
        match original_dir {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_DIR", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_DIR"),
        }
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_encrypted_export_format_and_passphrase_fallback() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

        let _guard = lock_env();
        let original_file = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        let original_dir = std::env::var("NUTCRACKER_VAULT_DIR").ok();

        let temp_dir =
            std::env::temp_dir().join(format!("nutcracker_export_test_{}", rand::random::<u32>()));
        let vault_path = temp_dir.join("vault.enc");
        std::env::set_var("NUTCRACKER_VAULT_FILE", &vault_path);

        create_vault("MasterPass123!".to_string()).expect("create_vault failed");
        let data = serde_json::json!({
            "entries": [{"id": "e1", "platform": "OpenAI", "value": "sk-secret-value-123"}]
        });
        save_vault("MasterPass123!".to_string(), data).expect("save failed");

        // 1. Encrypted export protected by an independent passphrase
        let export_path = temp_dir.join("backup.ncexport");
        export_vault(
            "MasterPass123!".to_string(),
            Some(export_path.to_string_lossy().to_string()),
            Some(true),
            Some("ExportPass456!".to_string()),
        )
        .expect("encrypted export failed");

        let mode = fs::metadata(&export_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let raw = fs::read_to_string(&export_path).unwrap();
        assert!(
            !raw.contains("sk-secret-value-123"),
            "encrypted export must not leak plaintext"
        );
        let envelope: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(envelope["format"], "nutcracker-encrypted-export");
        assert_eq!(envelope["version"].as_u64(), Some(1));
        assert_eq!(envelope["kdf"], "pbkdf2-sha256");
        assert_eq!(
            envelope["iterations"].as_u64(),
            Some(u64::from(PBKDF2_ITERS))
        );
        assert_eq!(envelope["cipher"], "aes-256-gcm");

        let salt = B64.decode(envelope["salt"].as_str().unwrap()).unwrap();
        let nonce = B64.decode(envelope["nonce"].as_str().unwrap()).unwrap();
        let ciphertext = B64
            .decode(envelope["ciphertext"].as_str().unwrap())
            .unwrap();
        assert_eq!(salt.len(), SALT_BYTES);
        assert_eq!(nonce.len(), NONCE_BYTES);
        let mut blob = Vec::with_capacity(nonce.len() + ciphertext.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);

        let key = derive_key("ExportPass456!", &salt);
        let plaintext =
            Zeroizing::new(decrypt(&blob, &key).expect("decrypt with export passphrase"));
        let parsed: Value = serde_json::from_str(&plaintext).unwrap();
        assert_eq!(parsed["entries"][0]["value"], "sk-secret-value-123");
        // A different passphrase must not decrypt the export.
        let wrong_key = derive_key("WrongExportPass!", &salt);
        assert!(decrypt(&blob, &wrong_key).is_err());

        // 2. Blank passphrase falls back to the master password
        let fallback_path = temp_dir.join("backup-master.ncexport");
        export_vault(
            "MasterPass123!".to_string(),
            Some(fallback_path.to_string_lossy().to_string()),
            Some(true),
            None,
        )
        .expect("encrypted export with master password failed");
        let env2: Value =
            serde_json::from_str(&fs::read_to_string(&fallback_path).unwrap()).unwrap();
        let salt2 = B64.decode(env2["salt"].as_str().unwrap()).unwrap();
        let nonce2 = B64.decode(env2["nonce"].as_str().unwrap()).unwrap();
        let ct2 = B64.decode(env2["ciphertext"].as_str().unwrap()).unwrap();
        let mut blob2 = Vec::with_capacity(nonce2.len() + ct2.len());
        blob2.extend_from_slice(&nonce2);
        blob2.extend_from_slice(&ct2);
        let key2 = derive_key("MasterPass123!", &salt2);
        let plain2 = Zeroizing::new(decrypt(&blob2, &key2).expect("decrypt with master password"));
        assert!(plain2.contains("sk-secret-value-123"));

        // 3. Short export passphrase is rejected
        let short_err = export_vault(
            "MasterPass123!".to_string(),
            Some(
                temp_dir
                    .join("short.ncexport")
                    .to_string_lossy()
                    .to_string(),
            ),
            Some(true),
            Some("short".to_string()),
        )
        .unwrap_err();
        assert_eq!(short_err.code(), "INVALID_ARGUMENT");

        // 4. Wrong master password is rejected for encrypted exports too
        let wrong_err = export_vault(
            "WrongMaster123!".to_string(),
            Some(
                temp_dir
                    .join("wrong.ncexport")
                    .to_string_lossy()
                    .to_string(),
            ),
            Some(true),
            Some("ExportPass456!".to_string()),
        )
        .unwrap_err();
        assert_eq!(wrong_err.code(), "AUTH_FAILED");

        match original_file {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_FILE", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_FILE"),
        }
        match original_dir {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_DIR", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_DIR"),
        }
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_concurrent_saves_are_serialized() {
        let _guard = lock_env();
        let original_file = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        let original_dir = std::env::var("NUTCRACKER_VAULT_DIR").ok();

        let temp_dir =
            std::env::temp_dir().join(format!("nutcracker_concurrent_{}", rand::random::<u32>()));
        let vault_path = temp_dir.join("vault.enc");
        std::env::set_var("NUTCRACKER_VAULT_FILE", &vault_path);

        create_vault("ConcurrentPass123!".to_string()).expect("create_vault failed");

        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|i| {
                    scope.spawn(move || {
                        let data = serde_json::json!({
                            "entries": [{
                                "id": format!("concurrent_{}", i),
                                "value": format!("sk-{}", i)
                            }]
                        });
                        save_vault("ConcurrentPass123!".to_string(), data)
                    })
                })
                .collect();
            for handle in handles {
                handle
                    .join()
                    .expect("save thread panicked")
                    .expect("concurrent save failed");
            }
        });

        let final_data = unlock_vault("ConcurrentPass123!".to_string())
            .expect("unlock after concurrent saves failed");
        let entries = final_data["entries"].as_array().expect("entries array");
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["id"]
            .as_str()
            .unwrap()
            .starts_with("concurrent_"));

        match original_file {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_FILE", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_FILE"),
        }
        match original_dir {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_DIR", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_DIR"),
        }
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_import_vault_command_formats_and_modes() {
        let _guard = lock_env();
        let original_file = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        let original_dir = std::env::var("NUTCRACKER_VAULT_DIR").ok();

        let temp_dir =
            std::env::temp_dir().join(format!("nutcracker_import_test_{}", rand::random::<u32>()));
        let vault_path = temp_dir.join("vault.enc");
        std::env::set_var("NUTCRACKER_VAULT_FILE", &vault_path);

        create_vault("ImportPass123!".to_string()).expect("create_vault failed");
        save_vault(
            "ImportPass123!".to_string(),
            serde_json::json!({
                "entries": [{
                    "id": "e1", "platform": "OpenAI", "label": "Prod",
                    "value": "sk-openai-1", "category": "AI"
                }]
            }),
        )
        .expect("save failed");

        // 1. Import a .env payload in merge mode
        let env_payload = "# comment\nOPENAI_API_KEY=sk-openai-1\nANTHROPIC_API_KEY=sk-ant-2\nexport GITHUB_TOKEN=ghp_3\nBROKEN\n";
        let res = import_vault(
            "ImportPass123!".to_string(),
            env_payload.to_string(),
            None,
            None,
        )
        .expect("env import failed");
        assert_eq!(res["format"], "env");
        assert_eq!(res["imported"], 2); // duplicate OpenAI key skipped
        assert_eq!(res["skipped"], 2); // duplicate + malformed line
        assert_eq!(res["total"], 3);

        let data = unlock_vault("ImportPass123!".to_string()).unwrap();
        let entries = data["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries
            .iter()
            .any(|e| e["platform"] == "Anthropic" && e["value"] == "sk-ant-2"));
        assert!(entries
            .iter()
            .any(|e| e["platform"] == "GitHub" && e["label"] == "GITHUB_TOKEN"));

        // 2. Export encrypted, then import it back in replace mode with an independent passphrase
        let export_path = temp_dir.join("backup.ncexport");
        export_vault(
            "ImportPass123!".to_string(),
            Some(export_path.to_string_lossy().to_string()),
            Some(true),
            Some("ExportPass456!".to_string()),
        )
        .expect("export failed");
        let envelope = fs::read_to_string(&export_path).unwrap();

        // Wrong passphrase fails with AUTH_FAILED and leaves the vault untouched
        let err = import_vault(
            "ImportPass123!".to_string(),
            envelope.clone(),
            Some("replace".to_string()),
            Some("WrongPass999!".to_string()),
        )
        .unwrap_err();
        assert_eq!(err.code(), "AUTH_FAILED");

        // Restore with replace mode using the correct passphrase
        let res = import_vault(
            "ImportPass123!".to_string(),
            envelope.clone(),
            Some("replace".to_string()),
            Some("ExportPass456!".to_string()),
        )
        .expect("encrypted import failed");
        assert_eq!(res["format"], "ncexport");
        assert_eq!(res["imported"], 3);
        assert_eq!(res["total"], 3);

        // Importing the same encrypted export again in merge mode skips everything
        let res = import_vault(
            "ImportPass123!".to_string(),
            envelope,
            Some("merge".to_string()),
            Some("ExportPass456!".to_string()),
        )
        .expect("merge import failed");
        assert_eq!(res["imported"], 0);
        assert_eq!(res["skipped"], 3);
        assert_eq!(res["total"], 3);

        // 3. Invalid inputs are rejected
        assert_eq!(
            import_vault("ImportPass123!".to_string(), "{bad".to_string(), None, None)
                .unwrap_err()
                .code(),
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            import_vault(
                "ImportPass123!".to_string(),
                "OPENAI_API_KEY=x".to_string(),
                Some("bogus".to_string()),
                None,
            )
            .unwrap_err()
            .code(),
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            import_vault(
                "WrongPass123!".to_string(),
                "OPENAI_API_KEY=x".to_string(),
                None,
                None
            )
            .unwrap_err()
            .code(),
            "AUTH_FAILED"
        );

        match original_file {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_FILE", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_FILE"),
        }
        match original_dir {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_DIR", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_DIR"),
        }
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_legacy_vault_unlock_and_argon2id_migration() {
        let _guard = lock_env();
        let original_file = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        let original_dir = std::env::var("NUTCRACKER_VAULT_DIR").ok();

        let temp_dir =
            std::env::temp_dir().join(format!("nutcracker_legacy_test_{}", rand::random::<u32>()));
        let vault_path = temp_dir.join("vault.enc");
        std::env::set_var("NUTCRACKER_VAULT_FILE", &vault_path);

        // Write a legacy PBKDF2 vault (32-byte salt + blob, no header)
        let salt = [0x77u8; SALT_BYTES];
        let key = derive_key("LegacyPass123!", &salt);
        let payload = r#"{"entries":[{"id":"legacy1","platform":"OpenAI","label":"Old","value":"sk-legacy","category":"AI"}]}"#;
        let blob = encrypt(payload, &key).unwrap();
        let mut legacy = Vec::with_capacity(SALT_BYTES + blob.len());
        legacy.extend_from_slice(&salt);
        legacy.extend_from_slice(&blob);
        write_vault_file_to(&vault_path, &legacy, false).expect("legacy write failed");

        assert_eq!(vault_kdf().unwrap(), "pbkdf2-sha256");
        let data = unlock_vault("LegacyPass123!".to_string()).expect("legacy unlock failed");
        assert_eq!(data["entries"][0]["value"], "sk-legacy");

        // Wrong password must not migrate or modify the file
        assert_eq!(
            migrate_vault("WrongPass123!".to_string())
                .unwrap_err()
                .code(),
            "AUTH_FAILED"
        );
        assert_ne!(&fs::read(&vault_path).unwrap()[..4], b"NCKV");

        // Migration upgrades in place and preserves data
        let res = migrate_vault("LegacyPass123!".to_string()).expect("migration failed");
        assert_eq!(res["migrated"], true);
        assert_eq!(res["kdf"], "argon2id");
        assert_eq!(&fs::read(&vault_path).unwrap()[..4], b"NCKV");
        assert_eq!(vault_kdf().unwrap(), "argon2id");

        // The snapshot taken before the rewrite is re-keyed: it holds the
        // upgraded Argon2id vault, never a copy under the legacy KDF.
        let bak_path = PathBuf::from(format!("{}.bak", vault_path.display()));
        assert!(bak_path.exists());
        assert_eq!(
            fs::metadata(&bak_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let bak_bytes = fs::read(&bak_path).unwrap();
        assert_eq!(&bak_bytes[..4], b"NCKV");
        assert_ne!(bak_bytes, legacy);

        let after = unlock_vault("LegacyPass123!".to_string()).expect("unlock after migration");
        assert_eq!(after["entries"][0]["value"], "sk-legacy");
        assert_eq!(
            unlock_vault("WrongPass123!".to_string())
                .unwrap_err()
                .code(),
            "AUTH_FAILED"
        );

        // Second migration is a no-op
        let again = migrate_vault("LegacyPass123!".to_string()).expect("second migration");
        assert_eq!(again["migrated"], false);

        // Changing the password on a legacy vault also upgrades it to Argon2id
        let legacy2_path = temp_dir.join("legacy2.enc");
        std::env::set_var("NUTCRACKER_VAULT_FILE", &legacy2_path);
        write_vault_file_to(&legacy2_path, &legacy, false).expect("legacy2 write failed");
        assert_eq!(vault_kdf().unwrap(), "pbkdf2-sha256");
        change_password(
            "LegacyPass123!".to_string(),
            "NewLegacyPass456!".to_string(),
        )
        .expect("change password on legacy vault failed");
        assert_eq!(&fs::read(&legacy2_path).unwrap()[..4], b"NCKV");
        assert_eq!(vault_kdf().unwrap(), "argon2id");
        let rotated = unlock_vault("NewLegacyPass456!".to_string()).expect("unlock rotated");
        assert_eq!(rotated["entries"][0]["value"], "sk-legacy");
        // The snapshot is re-encrypted with the new password: the superseded
        // password must not open it any more.
        let bak2 = fs::read(backup_path(&legacy2_path)).unwrap();
        let bak2_parsed = parse_vault(&bak2).unwrap();
        let stale_key = derive_vault_key("LegacyPass123!", &bak2_parsed).unwrap();
        assert!(decrypt_vault_blob(&bak2_parsed, &stale_key).is_err());
        let fresh_key = derive_vault_key("NewLegacyPass456!", &bak2_parsed).unwrap();
        assert!(decrypt_vault_blob(&bak2_parsed, &fresh_key)
            .unwrap()
            .contains("sk-legacy"));

        match original_file {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_FILE", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_FILE"),
        }
        match original_dir {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_DIR", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_DIR"),
        }
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_cross_runtime_bridge_with_python() {
        // Driven by tests/test_cross_compatibility.py; no-op in a normal cargo
        // test run when the NUTCRACKER_XRUST_* fixture variables are unset.
        let Ok(vault_path) = std::env::var("NUTCRACKER_XRUST_VAULT") else {
            return;
        };
        let _guard = lock_env();
        let export_path = std::env::var("NUTCRACKER_XRUST_NCEXPORT").unwrap();
        let json_path = std::env::var("NUTCRACKER_XRUST_JSON").unwrap();
        let out_export = std::env::var("NUTCRACKER_XRUST_OUT_EXPORT").unwrap();
        let password = std::env::var("NUTCRACKER_XRUST_PASSWORD").unwrap();
        let original_file = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        std::env::set_var("NUTCRACKER_VAULT_FILE", &vault_path);

        // 1. Python-written legacy PBKDF2 vault is recognized and migrated.
        assert_eq!(vault_kdf().unwrap(), "pbkdf2-sha256");
        let res = migrate_vault(password.clone()).expect("migrate python legacy vault");
        assert_eq!(res["migrated"], true);
        assert_eq!(&fs::read(&vault_path).unwrap()[..4], b"NCKV");
        let bak = PathBuf::from(format!("{vault_path}.bak"));
        assert_eq!(fs::read(&bak).unwrap(), fs::read(&vault_path).unwrap());
        let unlocked = unlock_vault(password.clone()).expect("unlock migrated vault");
        assert_eq!(unlocked["entries"].as_array().unwrap().len(), 1);
        assert_eq!(unlocked["entries"][0]["value"], "sk-python-legacy");

        // 2. Python-generated .ncexport imports in merge mode.
        let ncexport = fs::read_to_string(&export_path).unwrap();
        let merged = import_vault(
            password.clone(),
            ncexport,
            Some("merge".into()),
            Some("ExportPass123!".into()),
        )
        .expect("import python ncexport");
        assert_eq!(merged["imported"], 1);
        assert_eq!(merged["total"], 2);
        let unlocked = unlock_vault(password.clone()).unwrap();
        assert_eq!(unlocked["entries"].as_array().unwrap().len(), 2);

        // 3. Python JSON export replaces the vault content.
        let json_payload = fs::read_to_string(&json_path).unwrap();
        let replaced = import_vault(password.clone(), json_payload, Some("replace".into()), None)
            .expect("import python json replace");
        assert_eq!(replaced["imported"], 2);
        let unlocked = unlock_vault(password.clone()).unwrap();
        let entries = unlocked["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["label"], "From JSON A");

        // 4. Rust writes an encrypted export for Python to verify.
        export_vault(
            password.clone(),
            Some(out_export),
            Some(true),
            Some("RustExportPass123!".into()),
        )
        .expect("rust export");

        match original_file {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_FILE", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_FILE"),
        }
    }

    #[test]
    fn test_expired_backup_snapshot_is_pruned_on_unlock() {
        let _guard = lock_env();
        let original_file = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        let original_dir = std::env::var("NUTCRACKER_VAULT_DIR").ok();

        let temp_dir =
            std::env::temp_dir().join(format!("nutcracker_prune_test_{}", rand::random::<u32>()));
        let vault_path = temp_dir.join("vault.enc");
        std::env::set_var("NUTCRACKER_VAULT_FILE", &vault_path);
        create_vault("PrunePass123!".to_string()).expect("create_vault failed");
        let bak = backup_path(&vault_path);

        // A fresh snapshot is left alone, and unlock works without any snapshot.
        fs::write(&bak, fs::read(&vault_path).unwrap()).unwrap();
        unlock_vault("PrunePass123!".to_string()).expect("unlock with fresh snapshot");
        assert!(bak.exists());

        // A snapshot older than BACKUP_MAX_AGE is removed on the next unlock.
        let stale = fs::OpenOptions::new().write(true).open(&bak).unwrap();
        stale
            .set_modified(SystemTime::now() - BACKUP_MAX_AGE - Duration::from_secs(3_600))
            .unwrap();
        drop(stale);
        unlock_vault("PrunePass123!".to_string()).expect("unlock with stale snapshot");
        assert!(!bak.exists(), "expired snapshot must be pruned");
        unlock_vault("PrunePass123!".to_string()).expect("unlock without snapshot");

        match original_file {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_FILE", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_FILE"),
        }
        match original_dir {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_DIR", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_DIR"),
        }
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_sleep_gap_detection() {
        // Normal tick: wall and monotonic clocks advance together.
        assert!(!detect_sleep_gap(5_000, 5_000, 5_000));
        assert!(!detect_sleep_gap(5_100, 5_000, 5_000));
        // Machine slept for two minutes: wall clock jumps far ahead.
        assert!(detect_sleep_gap(125_000, 5_000, 5_000));
        // Backwards clock adjustment must not be mistaken for sleep.
        assert!(!detect_sleep_gap(1_000, 5_000, 5_000));
    }
}
