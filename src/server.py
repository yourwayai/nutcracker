#!/usr/bin/env python3
"""
Nutcracker — API Key Manager
Local HTTP server backend with AES-256-GCM encryption.
"""

import base64
import contextlib
import functools
import http.server
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    CRYPTO_OK = True
except ImportError:
    CRYPTO_OK = False

try:
    from argon2.low_level import Type as Argon2Type
    from argon2.low_level import hash_secret_raw
    ARGON2_OK = True
except ImportError:
    ARGON2_OK = False

# ── Dynamic Configuration Helpers ──────────────────────────────────────────────
def get_vault_dir() -> Path:
    return Path(os.environ.get('NUTCRACKER_VAULT_DIR', str(Path.home() / '.nutcracker')))

def get_vault_file() -> Path:
    env_file = os.environ.get('NUTCRACKER_VAULT_FILE', '').strip()
    if env_file:
        return Path(env_file)
    return get_vault_dir() / 'vault.enc'

def get_configured_port() -> int:
    return int(os.environ.get('NUTCRACKER_PORT', '17432'))

# Backward compatibility attributes (module-level defaults)
VAULT_DIR  = get_vault_dir()
VAULT_FILE = get_vault_file()
SALT_BYTES = 32
NONCE_BYTES = 12
PBKDF2_ITERS = 310_000
PORT = get_configured_port()
MIN_PASSWORD_LEN = 10
MAX_BODY_BYTES = 10 * 1024 * 1024
EXPORT_FORMAT = 'nutcracker-encrypted-export'
EXPORT_VERSION = 1
# Snapshots written before destructive rewrites (<vault>.bak) are deleted once
# they are older than this. Pruned opportunistically on unlock.
BACKUP_MAX_AGE_SECONDS = 7 * 24 * 60 * 60
# Vault format v2: "NCKV" magic + version + KDF id + params + salt, then the
# AES-256-GCM blob (nonce || ciphertext || tag). Legacy vaults have no header
# (32-byte salt || blob) and always use PBKDF2-HMAC-SHA256.
VAULT_MAGIC = b'NCKV'
VAULT_FORMAT_V2 = 2
# Format v3 has the v2 header layout, authenticated as AES-GCM AAD, so a
# tampered header (e.g. weakened Argon2id parameters) fails decryption instead
# of being silently accepted.
VAULT_FORMAT_LATEST = 3
KDF_ARGON2ID = 1
V2_HEADER_LEN = 52
ARGON2_M_COST = 19_456  # KiB (19 MiB, OWASP minimum recommendation)
ARGON2_T_COST = 2
ARGON2_P_COST = 1
# Upper bounds protect against crafted/corrupted headers that would otherwise
# request gigabytes of memory or minutes of CPU before authentication.
ARGON2_M_MIN, ARGON2_M_MAX = 8 * 1024, 256 * 1024  # 8 MiB .. 256 MiB
ARGON2_T_MIN, ARGON2_T_MAX = 1, 10
ARGON2_P_MIN, ARGON2_P_MAX = 1, 4
ARGON2_MAX_WORK = 2 * 1024 * 1024  # m_cost * t_cost cap (KiB passes; default = 38,912)
# Kept in sync with the meta tag in src/renderer/index.html and
# app.security.csp in src-tauri/tauri.conf.json.
CSP_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self' ipc: http://ipc.localhost; "
    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)
STATIC_EXTENSIONS = {'.css', '.js', '.png', '.ico', '.svg', '.jpg', '.jpeg', '.webp'}

# Serializes every read-modify-write flow on the vault so concurrent requests
# (e.g. rapid favorite/copy updates) cannot overwrite each other.
_VAULT_LOCK = threading.RLock()


def vault_lock_file() -> Path:
    """Path of the cross-process lock file guarding the vault (mirrors cli.rs)."""
    v_file = get_vault_file()
    return v_file.with_name(v_file.name + '.lock')


@contextlib.contextmanager
def _vault_file_lock():
    """Cross-process advisory lock (flock) on `<vault>.lock`.

    Serializes vault access between the desktop app and CLI tools (and any
    other process using the same vault file). Degrades to a no-op if the lock
    file cannot be created or flock is unavailable.
    """
    fd = None
    try:
        lock_path = vault_lock_file()
        lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
    except Exception as e:
        print(f'Warning: vault lock unavailable ({e}); continuing without the '
              'cross-process lock.', file=sys.stderr, flush=True)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        fd = None
    try:
        yield
    finally:
        if fd is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _serialized(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with _VAULT_LOCK, _vault_file_lock():
            return fn(*args, **kwargs)
    return wrapper

# ── Crypto ─────────────────────────────────────────────────────────────────────
def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERS,
    )
    return kdf.derive(password.encode('utf-8'))

def encrypt(plaintext: str, key: bytes, aad=None) -> bytes:
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode('utf-8'), aad)
    return nonce + ct  # nonce(12) + ciphertext+tag(len+16)

def decrypt(blob: bytes, key: bytes, aad=None) -> str:
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(key).decrypt(nonce, ct, aad).decode('utf-8')


class VaultFormatError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def derive_key_argon2(password: str, salt: bytes, m_cost: int = ARGON2_M_COST,
                      t_cost: int = ARGON2_T_COST, p_cost: int = ARGON2_P_COST) -> bytes:
    """Derive a 256-bit key with Argon2id (v1.3). Mirrors derive_key_argon2 in crypto.rs."""
    return hash_secret_raw(
        secret=password.encode('utf-8'),
        salt=salt,
        time_cost=t_cost,
        memory_cost=m_cost,
        parallelism=p_cost,
        hash_len=32,
        type=Argon2Type.ID,
    )


def _vault_header(version: int, m_cost: int, t_cost: int, p_cost: int, salt: bytes) -> bytes:
    """Serialize a versioned vault header (format v2 or v3 layout)."""
    return struct.pack(
        '>4sBBBBIII', VAULT_MAGIC, version, KDF_ARGON2ID, 0, 0, m_cost, t_cost, p_cost
    ) + salt


def _parse_vault_bytes(raw: bytes) -> dict:
    """Detect vault format and return its parameters without deriving a key.

    Mirrors parse_vault in crypto.rs. Format v3 has the v2 header layout but
    authenticates the header as AES-GCM AAD (``aad``), so a tampered header
    (e.g. weakened Argon2id parameters) fails decryption instead of being
    silently accepted.
    """
    if len(raw) >= 4 and raw[:4] == VAULT_MAGIC:
        if len(raw) < V2_HEADER_LEN + NONCE_BYTES + 16:
            raise VaultFormatError(ErrorCode.VAULT_CORRUPTED, 'Corrupted vault file (too short).')
        _, version, kdf_id, _, _, m_cost, t_cost, p_cost = struct.unpack('>4sBBBBIII', raw[:20])
        if version not in (VAULT_FORMAT_V2, VAULT_FORMAT_LATEST) or kdf_id != KDF_ARGON2ID:
            raise VaultFormatError(ErrorCode.VAULT_CORRUPTED, 'Unsupported vault format or KDF.')
        if not (ARGON2_M_MIN <= m_cost <= ARGON2_M_MAX) or not (ARGON2_T_MIN <= t_cost <= ARGON2_T_MAX) \
                or not (ARGON2_P_MIN <= p_cost <= ARGON2_P_MAX) \
                or m_cost * t_cost > ARGON2_MAX_WORK:
            raise VaultFormatError(ErrorCode.VAULT_CORRUPTED, 'Unsupported Argon2id parameters.')
        return {
            'version': version,
            'kdf': 'argon2id',
            'm_cost': m_cost,
            't_cost': t_cost,
            'p_cost': p_cost,
            'salt': raw[20:V2_HEADER_LEN],
            'blob': raw[V2_HEADER_LEN:],
            'aad': raw[:V2_HEADER_LEN] if version == VAULT_FORMAT_LATEST else None,
        }
    if len(raw) < SALT_BYTES + NONCE_BYTES + 16:
        raise VaultFormatError(ErrorCode.VAULT_CORRUPTED, 'Corrupted vault file (too short).')
    return {
        'version': 1,
        'kdf': 'pbkdf2-sha256',
        'iterations': PBKDF2_ITERS,
        'salt': raw[:SALT_BYTES],
        'blob': raw[SALT_BYTES:],
        'aad': None,
    }


def _derive_vault_key(password: str, parsed: dict) -> bytes:
    if parsed['kdf'] == 'argon2id':
        return derive_key_argon2(password, parsed['salt'], parsed['m_cost'], parsed['t_cost'], parsed['p_cost'])
    return derive_key(password, parsed['salt'])


def _encode_vault(parsed: dict, blob: bytes) -> bytes:
    """Rebuild the full vault file bytes for a blob encrypted for that same vault,
    preserving its format (v3, v2 or legacy)."""
    if parsed['version'] == 1:
        return parsed['salt'] + blob
    return _vault_header(
        parsed['version'], parsed['m_cost'], parsed['t_cost'], parsed['p_cost'], parsed['salt']
    ) + blob


def _decrypt_vault_blob(parsed: dict, key: bytes) -> str:
    """Decrypt the blob of a parsed vault with the AAD its format calls for."""
    return decrypt(parsed['blob'], key, parsed.get('aad'))


def _encrypt_vault_file(parsed: dict, key: bytes, text: str) -> bytes:
    """Encrypt ``text`` and return the complete vault file bytes for ``parsed``.

    Mirrors encrypt_vault_file in crypto.rs. Argon2id vaults are always written
    in the latest format with the header authenticated as AAD (a v2 file is
    upgraded here the first time it is saved); legacy PBKDF2 vaults keep their
    headerless format until an explicit KDF upgrade or password change.
    """
    if parsed['version'] == 1:
        return _encode_vault(parsed, encrypt(text, key))
    header = _vault_header(
        VAULT_FORMAT_LATEST, parsed['m_cost'], parsed['t_cost'], parsed['p_cost'], parsed['salt']
    )
    return header + encrypt(text, key, header)


def _new_argon2_vault_blob(password: str, payload_text: str) -> bytes:
    """Fresh Argon2id vault file: new salt, default params, latest format."""
    if not ARGON2_OK:
        raise RuntimeError('argon2-cffi is required to create or upgrade vaults to Argon2id.')
    salt = secrets.token_bytes(SALT_BYTES)
    key = derive_key_argon2(password, salt)
    header = _vault_header(VAULT_FORMAT_LATEST, ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, salt)
    return header + encrypt(payload_text, key, header)


def current_vault_kdf():
    """Return the KDF name of the on-disk vault without decrypting it."""
    try:
        raw = get_vault_file().read_bytes()
        return _parse_vault_bytes(raw)['kdf']
    except Exception:
        return None


def current_vault_format():
    """Return the format version of the on-disk vault (None if unreadable)."""
    try:
        raw = get_vault_file().read_bytes()
        return _parse_vault_bytes(raw)['version']
    except Exception:
        return None

# ── Error Codes ────────────────────────────────────────────────────────────────
class ErrorCode:
    AUTH_FAILED = "AUTH_FAILED"
    VAULT_CORRUPTED = "VAULT_CORRUPTED"
    VAULT_NOT_FOUND = "VAULT_NOT_FOUND"
    ALREADY_EXISTS = "ALREADY_EXISTS"
    INVALID_ARGUMENT = "INVALID_ARGUMENT"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    UNKNOWN_ENDPOINT = "UNKNOWN_ENDPOINT"
    FORBIDDEN = "FORBIDDEN"

def error_response(code: str, error: str) -> dict:
    return {'ok': False, 'code': code, 'error': error}

# ── Vault helpers ──────────────────────────────────────────────────────────────
def vault_exists() -> bool:
    return get_vault_file().exists()

def _write_vault_bytes(blob: bytes, exclusive: bool = False, target=None):
    # Create the directory and temp file next to the actual vault file so that
    # setting NUTCRACKER_VAULT_FILE to another directory/partition still works
    # (the final replace/link stays on the same filesystem).
    v_file = target if target is not None else get_vault_file()
    v_dir = v_file.parent
    existed = v_dir.exists()
    v_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Tighten only what we own: a directory created just now, or the default
    # ~/.nutcracker. A user-chosen NUTCRACKER_VAULT_FILE / _DIR may point at a
    # shared or synced folder whose permissions are not ours to change.
    if not existed or v_dir == Path.home() / '.nutcracker':
        try:
            v_dir.chmod(0o700)
        except OSError:
            pass
    tmp_file = v_dir / f'.{v_file.name}.tmp.{secrets.token_hex(4)}'
    # Create the temp file with owner-only 0600 permissions from the start so
    # there is no window where another user could read the encrypted bytes.
    fd = os.open(str(tmp_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as f:
            fd = None
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        if exclusive:
            # Atomic create-if-absent: hard_link fails with FileExistsError if
            # another process created the vault in the meantime.
            os.link(str(tmp_file), str(v_file))
            tmp_file.unlink()
        else:
            tmp_file.replace(v_file)
    except Exception:
        if fd is not None:
            os.close(fd)
        try:
            tmp_file.unlink()
        except OSError:
            pass
        raise


def _backup_file() -> Path:
    v_file = get_vault_file()
    return v_file.with_name(v_file.name + '.bak')


def _backup_vault_file():
    """Best-effort 0600 snapshot of the current vault before a destructive
    rewrite (password change, KDF migration, replace-mode import)."""
    try:
        v_file = get_vault_file()
        if not v_file.exists():
            return
        _write_vault_bytes(v_file.read_bytes(), target=_backup_file())
    except Exception:
        pass


def _retire_backup_file(blob: bytes):
    """Replace the pre-rewrite snapshot with the freshly written vault once the
    master password or KDF has changed, so the snapshot never outlives the
    credentials it was encrypted with: a superseded password or the legacy KDF
    must not keep unlocking a copy of the data. Deleted instead if it cannot be
    rewritten."""
    try:
        _write_vault_bytes(blob, target=_backup_file())
    except Exception:
        try:
            _backup_file().unlink()
        except OSError:
            pass


def _prune_expired_backup():
    """Best-effort removal of an expired snapshot; called on unlock."""
    try:
        bak = _backup_file()
        if time.time() - bak.stat().st_mtime > BACKUP_MAX_AGE_SECONDS:
            bak.unlink()
    except OSError:
        pass


@_serialized
def create_vault(password: str) -> dict:
    if not password:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Password required')
    if len(password) < MIN_PASSWORD_LEN:
        return error_response(
            ErrorCode.INVALID_ARGUMENT, f'Password must be at least {MIN_PASSWORD_LEN} characters.'
        )
    if vault_exists():
        return error_response(ErrorCode.ALREADY_EXISTS, 'Vault already exists. Unlock it instead of creating a new one.')
    if not ARGON2_OK:
        return error_response(ErrorCode.INTERNAL_ERROR, 'argon2-cffi is required to create Argon2id vaults.')
    try:
        payload = json.dumps({'entries': []})
        _write_vault_bytes(_new_argon2_vault_blob(password, payload), exclusive=True)
        return {'ok': True}
    except FileExistsError:
        return error_response(ErrorCode.ALREADY_EXISTS, 'Vault already exists. Unlock it instead of creating a new one.')
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, str(e))


def _read_and_parse_vault():
    """Read the vault file and parse its format header.
    Returns (parsed, None) or (None, error_response)."""
    if not vault_exists():
        return None, error_response(ErrorCode.VAULT_NOT_FOUND, 'Vault file not found.')
    try:
        raw = get_vault_file().read_bytes()
    except Exception as e:
        return None, error_response(ErrorCode.INTERNAL_ERROR, f'Failed to read vault file: {e}')
    try:
        return _parse_vault_bytes(raw), None
    except VaultFormatError as e:
        return None, error_response(e.code, e.message)


def _derive_or_error(password: str, parsed: dict):
    try:
        return _derive_vault_key(password, parsed), None
    except Exception:
        if parsed['kdf'] == 'argon2id' and not ARGON2_OK:
            return None, error_response(
                ErrorCode.INTERNAL_ERROR,
                'argon2-cffi is required to open Argon2id vaults. Run: python3 -m pip install argon2-cffi',
            )
        return None, error_response(ErrorCode.INTERNAL_ERROR, 'Key derivation failed.')


@_serialized
def unlock_vault(password: str) -> dict:
    if not password:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Password required')
    _prune_expired_backup()
    parsed, err = _read_and_parse_vault()
    if err is not None:
        return err
    key, err = _derive_or_error(password, parsed)
    if err is not None:
        return err
    try:
        text = _decrypt_vault_blob(parsed, key)
    except Exception:
        return error_response(ErrorCode.AUTH_FAILED, 'Wrong master password or corrupted vault.')
    try:
        data = json.loads(text)
    except Exception:
        return error_response(ErrorCode.VAULT_CORRUPTED, 'Corrupted vault payload: invalid JSON.')
    return {
        'ok': True,
        'data': data,
        'kdf': parsed['kdf'],
        'needs_upgrade': parsed['kdf'] != 'argon2id' or parsed['version'] < VAULT_FORMAT_LATEST,
        'format': parsed['version'],
    }


@_serialized
def save_vault(password: str, data: dict) -> dict:
    if not password:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Password required')
    if not isinstance(data, dict) or not isinstance(data.get('entries'), list):
        return error_response(
            ErrorCode.INVALID_ARGUMENT,
            'Vault data must be an object with an "entries" list.',
        )
    parsed, err = _read_and_parse_vault()
    if err is not None:
        return err
    key, err = _derive_or_error(password, parsed)
    if err is not None:
        return err
    try:
        # Verify the supplied password against the existing ciphertext before
        # overwriting, otherwise a wrong password would silently re-key the
        # vault and permanently lock the user out.
        _decrypt_vault_blob(parsed, key)
    except Exception:
        return error_response(ErrorCode.AUTH_FAILED, 'Wrong master password.')
    try:
        text = json.dumps(data)
        _write_vault_bytes(_encrypt_vault_file(parsed, key, text))
        return {'ok': True}
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, str(e))


@_serialized
def change_password(old_pw: str, new_pw: str) -> dict:
    if not old_pw or not new_pw:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Both old and new passwords are required.')
    if len(new_pw) < MIN_PASSWORD_LEN:
        return error_response(
            ErrorCode.INVALID_ARGUMENT,
            f'New password must be at least {MIN_PASSWORD_LEN} characters.',
        )
    if not ARGON2_OK:
        return error_response(ErrorCode.INTERNAL_ERROR, 'argon2-cffi is required to change passwords.')
    parsed, err = _read_and_parse_vault()
    if err is not None:
        return err
    old_key, err = _derive_or_error(old_pw, parsed)
    if err is not None:
        return err
    try:
        text = _decrypt_vault_blob(parsed, old_key)
    except Exception:
        return error_response(ErrorCode.AUTH_FAILED, 'Wrong current password.')
    try:
        # Changing the password always writes the latest Argon2id vault format.
        _backup_vault_file()
        blob = _new_argon2_vault_blob(new_pw, text)
        _write_vault_bytes(blob)
        # The snapshot was encrypted with the old password: replace it.
        _retire_backup_file(blob)
        return {'ok': True}
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, str(e))


@_serialized
def migrate_vault(password: str) -> dict:
    """Upgrade a legacy PBKDF2 vault to Argon2id in place (same password/data)."""
    if not password:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Password required')
    if not ARGON2_OK:
        return error_response(ErrorCode.INTERNAL_ERROR, 'argon2-cffi is required to upgrade vaults to Argon2id.')
    parsed, err = _read_and_parse_vault()
    if err is not None:
        return err
    # v3: Upgrade legacy PBKDF2 vaults and v2 files (header not yet
    # authenticated) alike; the current format is left untouched.
    if parsed['version'] == VAULT_FORMAT_LATEST:
        return {'ok': True, 'migrated': False, 'kdf': parsed['kdf'], 'format': VAULT_FORMAT_LATEST}
    old_key, err = _derive_or_error(password, parsed)
    if err is not None:
        return err
    try:
        text = _decrypt_vault_blob(parsed, old_key)
    except Exception:
        return error_response(ErrorCode.AUTH_FAILED, 'Wrong master password.')
    try:
        _backup_vault_file()
        blob = _new_argon2_vault_blob(password, text)
        _write_vault_bytes(blob)
        # The snapshot still uses the legacy KDF: replace it.
        _retire_backup_file(blob)
        return {'ok': True, 'migrated': True, 'kdf': 'argon2id', 'format': VAULT_FORMAT_LATEST}
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, str(e))


def build_encrypted_export(payload_text: str, passphrase: str) -> str:
    """Wrap a vault payload in a self-describing, passphrase-encrypted envelope."""
    salt = secrets.token_bytes(SALT_BYTES)
    key = derive_key(passphrase, salt)
    blob = encrypt(payload_text, key)
    nonce, ciphertext = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
    envelope = {
        'format': EXPORT_FORMAT,
        'version': EXPORT_VERSION,
        'kdf': 'pbkdf2-sha256',
        'iterations': PBKDF2_ITERS,
        'cipher': 'aes-256-gcm',
        'salt': base64.b64encode(salt).decode('ascii'),
        'nonce': base64.b64encode(nonce).decode('ascii'),
        'ciphertext': base64.b64encode(ciphertext).decode('ascii'),
    }
    return json.dumps(envelope, indent=2)


@_serialized
def export_vault(password: str, export_path: str, encrypted: bool = False, passphrase: str = '') -> dict:
    if not password:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Password required')
    if passphrase and len(passphrase) < MIN_PASSWORD_LEN:
        return error_response(
            ErrorCode.INVALID_ARGUMENT,
            f'Export passphrase must be at least {MIN_PASSWORD_LEN} characters.',
        )
    parsed, err = _read_and_parse_vault()
    if err is not None:
        return err
    key, err = _derive_or_error(password, parsed)
    if err is not None:
        return err
    try:
        text = _decrypt_vault_blob(parsed, key)
    except Exception:
        return error_response(ErrorCode.AUTH_FAILED, 'Wrong master password.')

    try:
        if encrypted:
            # A blank passphrase reuses the already-verified master password.
            output = build_encrypted_export(text, passphrase or password)
        else:
            output = text
        # Resolve the parent but never the final component: a symbolic link
        # planted at the export path must not redirect the (partly attacker-
        # influenced) export onto any file this process can write.
        target = Path(export_path).expanduser()
        target = target.parent.resolve() / target.name
        if target.is_symlink():
            return error_response(
                ErrorCode.INVALID_ARGUMENT, 'Export path is a symbolic link; choose a regular file path.'
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        # Exports contain either raw API keys or an encrypted payload: create
        # with owner-only 0600 permissions (and tighten pre-existing files).
        fd = os.open(
            str(target),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0),
            0o600,
        )
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(output)
        return {'ok': True, 'encrypted': bool(encrypted)}
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, str(e))

# ── Import (.ncexport / Nutcracker JSON / .env) ────────────────────────────────
# Kept in sync with PLATFORM_PREFIXES in src-tauri/src/import.rs.
PLATFORM_PREFIXES = {
    'OPENAI': ('OpenAI', 'AI'),
    'CHATGPT': ('OpenAI', 'AI'),
    'ANTHROPIC': ('Anthropic', 'AI'),
    'CLAUDE': ('Anthropic', 'AI'),
    'GOOGLE': ('Google', 'AI'),
    'GEMINI': ('Google', 'AI'),
    'GROQ': ('Groq', 'AI'),
    'MISTRAL': ('Mistral', 'AI'),
    'COHERE': ('Cohere', 'AI'),
    'OPENROUTER': ('OpenRouter', 'AI'),
    'HUGGINGFACE': ('Hugging Face', 'AI'),
    'HF': ('Hugging Face', 'AI'),
    'DEEPSEEK': ('DeepSeek', 'AI'),
    'XAI': ('xAI', 'AI'),
    'GROK': ('xAI', 'AI'),
    'PERPLEXITY': ('Perplexity', 'AI'),
    'AWS': ('AWS', 'Cloud'),
    'AMAZON': ('AWS', 'Cloud'),
    'AZURE': ('Azure', 'Cloud'),
    'CLOUDFLARE': ('Cloudflare', 'Cloud'),
    'DIGITALOCEAN': ('DigitalOcean', 'Cloud'),
    'GITHUB': ('GitHub', 'Dev'),
    'GH': ('GitHub', 'Dev'),
    'GITLAB': ('GitLab', 'Dev'),
    'VERCEL': ('Vercel', 'Dev'),
    'NETLIFY': ('Netlify', 'Dev'),
    'STRIPE': ('Stripe', 'Payment'),
    'PAYPAL': ('PayPal', 'Payment'),
    'SLACK': ('Slack', 'Productivity'),
    'NOTION': ('Notion', 'Productivity'),
    'LINEAR': ('Linear', 'Productivity'),
    'SUPABASE': ('Supabase', 'Database'),
    'FIREBASE': ('Firebase', 'Database'),
    'MONGODB': ('MongoDB', 'Database'),
    'MONGO': ('MongoDB', 'Database'),
    'TWILIO': ('Twilio', 'Communication'),
    'SENDGRID': ('SendGrid', 'Communication'),
    'RESEND': ('Resend', 'Communication'),
}
PRESET_CATEGORIES = {name: category for name, category in PLATFORM_PREFIXES.values()}
ENV_KEY_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
IMPORT_MODES = ('merge', 'replace')


def _now_iso() -> str:
    return time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime())


def _new_entry_id() -> str:
    return f'imp_{secrets.token_hex(16)}'


def _infer_platform_from_key(env_key: str):
    prefix = env_key.split('_', 1)[0].upper()
    if prefix in PLATFORM_PREFIXES:
        return PLATFORM_PREFIXES[prefix]
    return (prefix.title() if prefix else 'Imported', 'Other')


def _normalize_import_entry(raw):
    if not isinstance(raw, dict):
        return None
    value = raw.get('value', raw.get('key'))
    if not isinstance(value, str) or not value.strip():
        return None
    value = value.strip()

    platform = raw.get('platform')
    if not isinstance(platform, str) or not platform.strip():
        platform = 'Imported'
    platform = platform.strip()

    label = raw.get('label', raw.get('title', ''))
    label = label.strip() if isinstance(label, str) else ''
    notes = raw.get('notes', '')
    notes = notes if isinstance(notes, str) else ''
    category = raw.get('category')
    category = category.strip() if isinstance(category, str) else ''
    if not category:
        category = PRESET_CATEGORIES.get(platform, 'Other')

    entry_id = raw.get('id')
    if not isinstance(entry_id, str) or not entry_id.strip():
        entry_id = _new_entry_id()
    created_at = raw.get('createdAt')
    if not isinstance(created_at, str) or not created_at.strip():
        created_at = _now_iso()

    entry = {
        'id': entry_id,
        'platform': platform,
        'label': label,
        'value': value,
        'category': category,
        'notes': notes,
        'createdAt': created_at,
    }
    if raw.get('favorite') is True:
        entry['favorite'] = True
    if isinstance(raw.get('lastUsedAt'), str) and raw['lastUsedAt']:
        entry['lastUsedAt'] = raw['lastUsedAt']
    return entry


def _parse_env_value(text: str, start: int, next_line: int):
    """Parse one .env value starting at ``start``.

    Supports single/double quoted values (including multi-line values and
    common backslash escapes inside double quotes), unquoted values with
    inline `` # comment`` stripping, and values containing ``=`` or ``#``.
    Returns ``(value, next_index, ok)``.
    """
    n = len(text)
    i = start
    while i < n and text[i] in (' ', '\t'):
        i += 1
    if i < n and text[i] in ('"', "'"):
        quote = text[i]
        i += 1
        out = []
        closed = False
        while i < n:
            ch = text[i]
            if quote == '"' and ch == '\\' and i + 1 < n:
                nxt = text[i + 1]
                if nxt in ('n', 't', 'r', '"', '\\'):
                    out.append({'n': '\n', 't': '\t', 'r': '\r', '"': '"', '\\': '\\'}[nxt])
                    i += 2
                    continue
                out.append('\\')
                i += 1
                continue
            if ch == quote:
                closed = True
                i += 1
                break
            out.append(ch)
            i += 1
        if not closed:
            return None, next_line, False
        # Ignore trailing spaces and an optional comment after the closing quote.
        newline = text.find('\n', i)
        return ''.join(out), (n if newline == -1 else newline + 1), True
    newline = text.find('\n', i)
    end = n if newline == -1 else newline
    raw = text[i:end]
    # Strip an inline comment only when '#' is preceded by whitespace, so
    # tokens such as "abc#def" or base64 "a=b#c" stay intact.
    for idx in range(1, len(raw)):
        if raw[idx] == '#' and raw[idx - 1] in (' ', '\t'):
            raw = raw[:idx]
            break
    return raw.rstrip(' \t\r'), (n if newline == -1 else newline + 1), True


def parse_env_entries(text: str):
    """Parse .env text into vault entries; returns (entries, skipped_lines)."""
    entries = []
    skipped = 0
    pos = 0
    n = len(text)
    while pos < n:
        newline = text.find('\n', pos)
        line_end = n if newline == -1 else newline
        next_line = n if newline == -1 else newline + 1
        line = text[pos:line_end]
        line_start = pos
        pos = next_line
        cursor = 0
        while cursor < len(line) and line[cursor] in (' ', '\t'):
            cursor += 1
        if cursor >= len(line) or line[cursor] == '#':
            continue
        if line.startswith('export ', cursor):
            cursor += 7
            while cursor < len(line) and line[cursor] in (' ', '\t'):
                cursor += 1
        eq = line.find('=', cursor)
        if eq == -1:
            skipped += 1
            continue
        key = line[cursor:eq].strip()
        if not key or not ENV_KEY_RE.match(key):
            skipped += 1
            continue
        value, next_pos, ok = _parse_env_value(text, line_start + eq + 1, next_line)
        if not ok or not value:
            skipped += 1
            continue
        pos = next_pos
        platform, category = _infer_platform_from_key(key)
        entries.append({
            'id': _new_entry_id(),
            'platform': platform,
            'label': key,
            'value': value,
            'category': category,
            'notes': '',
            'createdAt': _now_iso(),
        })
    return entries, skipped


def _decrypt_export_envelope(envelope: dict, master_password: str, passphrase: str):
    if envelope.get('version') != EXPORT_VERSION:
        return None, error_response(ErrorCode.INVALID_ARGUMENT, 'Unsupported export version.')
    if envelope.get('kdf') != 'pbkdf2-sha256' or envelope.get('cipher') != 'aes-256-gcm':
        return None, error_response(ErrorCode.INVALID_ARGUMENT, 'Unsupported export KDF or cipher.')
    if envelope.get('iterations') != PBKDF2_ITERS:
        return None, error_response(ErrorCode.INVALID_ARGUMENT, 'Unsupported export KDF parameters.')
    try:
        salt = base64.b64decode(envelope['salt'], validate=True)
        nonce = base64.b64decode(envelope['nonce'], validate=True)
        ciphertext = base64.b64decode(envelope['ciphertext'], validate=True)
    except Exception:
        return None, error_response(ErrorCode.INVALID_ARGUMENT, 'Malformed export envelope.')
    if len(salt) != SALT_BYTES or len(nonce) != NONCE_BYTES or len(ciphertext) < 16:
        return None, error_response(ErrorCode.INVALID_ARGUMENT, 'Malformed export envelope.')
    secret = passphrase or master_password
    try:
        key = derive_key(secret, salt)
        text = decrypt(nonce + ciphertext, key)
    except Exception:
        return None, error_response(ErrorCode.AUTH_FAILED, 'Wrong export passphrase or corrupted export file.')
    try:
        data = json.loads(text)
    except Exception:
        return None, error_response(ErrorCode.VAULT_CORRUPTED, 'Corrupted export payload: invalid JSON.')
    if not isinstance(data, dict) or not isinstance(data.get('entries'), list):
        return None, error_response(ErrorCode.INVALID_ARGUMENT, 'Export payload does not contain a valid entries list.')
    return data, None


def parse_import_payload(payload_text: str, master_password: str, passphrase: str = ''):
    """Detect the import format and return (format, raw_entries, invalid_count)."""
    stripped = payload_text.lstrip('\ufeff \t\r\n')
    if not stripped:
        return None, None, error_response(ErrorCode.INVALID_ARGUMENT, 'Import file is empty.')
    if stripped.startswith('{') or stripped.startswith('['):
        try:
            parsed = json.loads(stripped)
        except Exception:
            return None, None, error_response(ErrorCode.INVALID_ARGUMENT, 'Invalid JSON import file.')
        if isinstance(parsed, dict) and parsed.get('format') == EXPORT_FORMAT:
            data, err = _decrypt_export_envelope(parsed, master_password, passphrase)
            if err is not None:
                return None, None, err
            return 'ncexport', data['entries'], 0
        if isinstance(parsed, dict) and isinstance(parsed.get('entries'), list):
            return 'json', parsed['entries'], 0
        return None, None, error_response(
            ErrorCode.INVALID_ARGUMENT,
            'Unrecognized JSON format. Expected a Nutcracker export or {"entries": [...]}.',
        )
    entries, skipped = parse_env_entries(stripped)
    if not entries:
        return None, None, error_response(ErrorCode.INVALID_ARGUMENT, 'No KEY=VALUE pairs found in .env file.')
    return 'env', entries, skipped


@_serialized
def import_vault(password: str, payload_text: str, mode: str = 'merge', passphrase: str = '') -> dict:
    if not password:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Password required')
    if mode not in IMPORT_MODES:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Import mode must be "merge" or "replace".')
    if not isinstance(payload_text, str) or not payload_text.strip():
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Import file is empty.')
    parsed, err = _read_and_parse_vault()
    if err is not None:
        return err
    key, err = _derive_or_error(password, parsed)
    if err is not None:
        return err
    try:
        text = _decrypt_vault_blob(parsed, key)
        current = json.loads(text)
    except Exception:
        return error_response(ErrorCode.AUTH_FAILED, 'Wrong master password.')
    if not isinstance(current, dict):
        return error_response(ErrorCode.VAULT_CORRUPTED, 'Corrupted vault payload.')

    fmt, raw_entries, parse_skipped = parse_import_payload(payload_text, password, passphrase)
    if fmt is None:
        # parse_skipped carries the error response
        return parse_skipped

    normalized = []
    invalid = parse_skipped
    for raw_entry in raw_entries:
        entry = _normalize_import_entry(raw_entry)
        if entry is None:
            invalid += 1
        else:
            normalized.append(entry)
    if not normalized:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'No valid entries found in import file.')

    existing = current.get('entries') if isinstance(current.get('entries'), list) else []
    existing = [e for e in existing if isinstance(e, dict)]

    if mode == 'replace':
        used_ids = set()
        result_entries = []
        for entry in normalized:
            if entry['id'] in used_ids:
                entry['id'] = _new_entry_id()
            used_ids.add(entry['id'])
            result_entries.append(entry)
        imported_count = len(result_entries)
        skipped_count = invalid
    else:
        used_ids = {str(e.get('id')) for e in existing if e.get('id')}
        seen = {
            (str(e.get('platform', '')).strip().lower(), str(e.get('value', '')))
            for e in existing
        }
        result_entries = list(existing)
        imported_count = 0
        skipped_count = invalid
        for entry in normalized:
            signature = (entry['platform'].lower(), entry['value'])
            if signature in seen:
                skipped_count += 1
                continue
            if entry['id'] in used_ids:
                entry['id'] = _new_entry_id()
            used_ids.add(entry['id'])
            seen.add(signature)
            result_entries.append(entry)
            imported_count += 1

    new_data = dict(current)
    new_data['entries'] = result_entries
    try:
        new_text = json.dumps(new_data)
        if mode == 'replace':
            _backup_vault_file()
        _write_vault_bytes(_encrypt_vault_file(parsed, key, new_text))
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, str(e))
    return {
        'ok': True,
        'format': fmt,
        'mode': mode,
        'imported': imported_count,
        'skipped': skipped_count,
        'total': len(result_entries),
    }

# ── HTTP Handler ───────────────────────────────────────────────────────────────
STATIC_DIR = Path(__file__).parent / 'renderer'

class NutcrackerHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # silence access log

    def _port(self) -> int:
        if hasattr(self, 'server') and hasattr(self.server, 'server_address'):
            return self.server.server_address[1]
        return get_configured_port()

    def _allowed_origins(self):
        port = self._port()
        return {
            f'http://localhost:{port}',
            f'http://127.0.0.1:{port}',
            f'http://[::1]:{port}',
        }

    def _allowed_hosts(self):
        port = self._port()
        return {
            f'localhost:{port}',
            f'127.0.0.1:{port}',
            f'[::1]:{port}',
        }

    def _request_allowed(self) -> bool:
        """Reject cross-site browser requests and DNS-rebinding Host headers."""
        host = (self.headers.get('Host') or '').strip().lower()
        if host and host not in self._allowed_hosts():
            return False
        origin = (self.headers.get('Origin') or '').strip().lower()
        if origin and origin not in self._allowed_origins():
            return False
        return True

    def _reject_forbidden(self):
        self.send_json(error_response(ErrorCode.FORBIDDEN, 'Forbidden origin or host'), 403)

    @staticmethod
    def _resolve_static(rel_path: str):
        try:
            base = STATIC_DIR.resolve()
            candidate = (base / rel_path).resolve()
            if not candidate.is_relative_to(base):
                return None
            return candidate
        except Exception:
            return None

    def send_json(self, data, code=200):
        body = json.dumps(data).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Cache-Control', 'no-store')
        origin = (self.headers.get('Origin') or '').strip().lower()
        if origin in self._allowed_origins():
            self.send_header('Access-Control-Allow-Origin', origin)
            self.send_header('Vary', 'Origin')
        self.end_headers()
        self.wfile.write(body)

    def send_static(self, path: Path):
        if not path.exists():
            self.send_error(404)
            return
        content = path.read_bytes()
        mime = {
            '.html': 'text/html; charset=utf-8',
            '.css':  'text/css; charset=utf-8',
            '.js':   'application/javascript; charset=utf-8',
            '.png':  'image/png',
            '.ico':  'image/x-icon',
            '.svg':  'image/svg+xml',
            '.jpg':  'image/jpeg',
            '.jpeg': 'image/jpeg',
            '.webp': 'image/webp',
        }.get(path.suffix, 'application/octet-stream')
        self.send_response(200)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(content)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        if path.suffix == '.html':
            self.send_header('Content-Security-Policy', CSP_POLICY)
            # Browsers ignore `frame-ancestors` in a <meta> tag, so the page
            # must not be framable: an attacker site could otherwise overlay
            # the UI and trick clicks on Copy / Delete / Export.
            self.send_header('X-Frame-Options', 'DENY')
        self.end_headers()
        self.wfile.write(content)

    def do_OPTIONS(self):
        if not self._request_allowed():
            self._reject_forbidden()
            return
        origin = (self.headers.get('Origin') or '').strip().lower()
        self.send_response(204)
        if origin in self._allowed_origins():
            self.send_header('Access-Control-Allow-Origin', origin)
            self.send_header('Vary', 'Origin')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.end_headers()

    def do_GET(self):
        if not self._request_allowed():
            self._reject_forbidden()
            return
        parsed = urllib.parse.urlparse(self.path)
        path   = parsed.path.lstrip('/')

        if path == '' or path == 'index.html':
            self.send_static(STATIC_DIR / 'index.html')
        elif Path(path).suffix.lower() in STATIC_EXTENSIONS:
            target = self._resolve_static(path)
            if target is None:
                self.send_error(404)
            else:
                self.send_static(target)
        elif path == 'api/status':
            actual_port = self._port()
            self.send_json({
                'vault_exists': vault_exists(),
                'vault_path': str(get_vault_file()),
                'crypto_ok': CRYPTO_OK,
                'argon2_ok': ARGON2_OK,
                'kdf': current_vault_kdf(),
                'format': current_vault_format(),
                'port': actual_port,
            })
        else:
            self.send_error(404)

    def do_POST(self):
        if not self._request_allowed():
            self._reject_forbidden()
            return
        raw_length = self.headers.get('Content-Length', '0')
        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            self.send_json(error_response(ErrorCode.INVALID_ARGUMENT, 'Invalid Content-Length'), 400)
            return
        if length < 0:
            self.send_json(error_response(ErrorCode.INVALID_ARGUMENT, 'Invalid Content-Length'), 400)
            return
        if length > MAX_BODY_BYTES:
            self.send_json(error_response(ErrorCode.INVALID_ARGUMENT, 'Request body too large'), 413)
            return
        body = self.rfile.read(length)
        try:
            req = json.loads(body) if body else {}
        except Exception:
            self.send_json(error_response(ErrorCode.INVALID_ARGUMENT, 'Invalid JSON'), 400)
            return
        if not isinstance(req, dict):
            self.send_json(error_response(ErrorCode.INVALID_ARGUMENT, 'Request body must be a JSON object'), 400)
            return

        path = urllib.parse.urlparse(self.path).path

        if path == '/api/vault/exists':
            self.send_json({'ok': True, 'exists': vault_exists()})

        elif path == '/api/vault/create':
            pw = req.get('password', '')
            if not pw:
                self.send_json(error_response(ErrorCode.INVALID_ARGUMENT, 'Password required'))
            else:
                self.send_json(create_vault(pw))

        elif path == '/api/vault/unlock':
            pw = req.get('password', '')
            self.send_json(unlock_vault(pw))

        elif path == '/api/vault/save':
            pw   = req.get('password', '')
            data = req.get('data', {})
            self.send_json(save_vault(pw, data))

        elif path == '/api/vault/change_password':
            self.send_json(change_password(
                req.get('old_password', ''),
                req.get('new_password', ''),
            ))

        elif path == '/api/vault/export':
            pw   = req.get('password', '')
            encrypted = bool(req.get('encrypted', False))
            passphrase = req.get('passphrase', '') or ''
            default_name = 'nutcracker-export.ncexport' if encrypted else 'nutcracker-export.json'
            dest = req.get('path') or str(Path.home() / default_name)
            self.send_json(export_vault(pw, dest, encrypted=encrypted, passphrase=passphrase))

        elif path == '/api/vault/import':
            pw = req.get('password', '')
            payload = req.get('payload', '')
            mode = req.get('mode', 'merge') or 'merge'
            passphrase = req.get('passphrase', '') or ''
            if not isinstance(payload, str):
                self.send_json(error_response(ErrorCode.INVALID_ARGUMENT, 'Import payload must be text'))
            elif not isinstance(mode, str) or not isinstance(passphrase, str):
                self.send_json(error_response(ErrorCode.INVALID_ARGUMENT, 'Invalid import parameters'))
            else:
                self.send_json(import_vault(pw, payload, mode=mode, passphrase=passphrase))

        elif path == '/api/vault/migrate':
            self.send_json(migrate_vault(req.get('password', '')))

        else:
            self.send_json(error_response(ErrorCode.UNKNOWN_ENDPOINT, 'Unknown endpoint'), 404)


# ── Main ───────────────────────────────────────────────────────────────────────
def is_headless() -> bool:
    """
    Intelligently detect whether Nutcracker is running in a headless / non-GUI environment:
    1. Explicit env vars: NUTCRACKER_NO_BROWSER or NUTCRACKER_HEADLESS set to truthy value ('1', 'true', 'yes').
    2. CI environments: CI, GITHUB_ACTIONS, GITLAB_CI, TRAVIS, CIRCLECI, CONTINUOUS_INTEGRATION.
    3. Non-macOS systems without a graphical display server (neither DISPLAY nor WAYLAND_DISPLAY is set).
    4. Non-interactive environments where stdin is not an interactive TTY (e.g. piped, redirected, background).
    """
    # 1. Explicit environment variables
    for var in ('NUTCRACKER_NO_BROWSER', 'NUTCRACKER_HEADLESS'):
        val = os.environ.get(var, '').strip().lower()
        if val in ('1', 'true', 'yes'):
            return True

    # 2. CI environment detection
    ci_vars = ('CI', 'GITHUB_ACTIONS', 'GITLAB_CI', 'TRAVIS', 'CIRCLECI', 'CONTINUOUS_INTEGRATION')
    for var in ci_vars:
        val = os.environ.get(var, '').strip().lower()
        if val and val not in ('0', 'false', 'no'):
            return True

    # 3. Non-macOS without graphical display (Linux / BSD / etc.)
    if sys.platform != 'darwin':
        has_display = bool(os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY'))
        if not has_display:
            return True

    # 4. Non-interactive execution (pipes, redirected stdin, background tasks)
    try:
        if sys.stdin is None or not sys.stdin.isatty():
            return True
    except Exception:
        return True

    return False

def open_browser(port: int = None):
    if port is None:
        port = get_configured_port()
    url = f'http://localhost:{port}'
    time.sleep(0.4)
    # Try Chrome/Brave app mode first for a desktop-app look, fallback to default browser
    candidates = []
    if sys.platform == 'darwin':
        candidates = [
            ['open', '-n', '-a', 'Google Chrome', '--args', f'--app={url}', '--window-size=1100,750'],
            ['open', '-n', '-a', 'Brave Browser', '--args', f'--app={url}'],
            ['open', url],
        ]
    elif sys.platform.startswith('linux'):
        candidates = [
            ['google-chrome', f'--app={url}', '--window-size=1100,750'],
            ['brave-browser', f'--app={url}'],
            ['xdg-open', url],
        ]
    else:
        candidates = [['open', url]]

    for cmd in candidates:
        try:
            res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if res.returncode == 0:
                return
        except Exception:
            continue

    try:
        import webbrowser
        webbrowser.open(url)
    except Exception:
        pass

def create_server(host: str = '127.0.0.1', port: int = None) -> http.server.ThreadingHTTPServer:
    if port is None:
        port = get_configured_port()
    return http.server.ThreadingHTTPServer((host, port), NutcrackerHandler)

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Nutcracker API Key Manager Backend")
    parser.add_argument("--port", "-p", type=int, default=None, help="Port to listen on (or set NUTCRACKER_PORT)")
    parser.add_argument("--vault-file", type=str, default=None, help="Path to vault.enc (or set NUTCRACKER_VAULT_FILE)")
    parser.add_argument("--vault-dir", type=str, default=None, help="Path to vault dir (or set NUTCRACKER_VAULT_DIR)")
    parser.add_argument("--no-browser", "--headless", dest="no_browser", action="store_true", help="Do not launch browser on startup (headless mode)")
    args, _ = parser.parse_known_args()

    if args.port is not None:
        os.environ['NUTCRACKER_PORT'] = str(args.port)
    if args.vault_file is not None:
        os.environ['NUTCRACKER_VAULT_FILE'] = str(args.vault_file)
    if args.vault_dir is not None:
        os.environ['NUTCRACKER_VAULT_DIR'] = str(args.vault_dir)
    if args.no_browser:
        os.environ['NUTCRACKER_NO_BROWSER'] = "1"
        os.environ['NUTCRACKER_HEADLESS'] = "1"

    if not CRYPTO_OK or not ARGON2_OK:
        missing = []
        if not CRYPTO_OK:
            missing.append('cryptography')
        if not ARGON2_OK:
            missing.append('argon2-cffi')
        print(f'ERROR: required Python package(s) not installed: {", ".join(missing)}')
        print(f'Run: python3 -m pip install {" ".join(missing)} --user')
        sys.exit(1)

    port = get_configured_port()

    # If already running on non-zero port, focus existing window and exit cleanly
    if port != 0:
        try:
            req = urllib.request.Request(f'http://localhost:{port}/api/status')
            with urllib.request.urlopen(req, timeout=0.8) as resp:
                if resp.status == 200:
                    print(f'🔐 Nutcracker is already running on port {port}.', flush=True)
                    if is_headless():
                        print(f'   Headless environment detected. Serving API at http://localhost:{port} without GUI.', flush=True)
                    else:
                        print('   Opening browser window...', flush=True)
                        open_browser(port)
                    return
        except Exception:
            pass

    server = create_server('127.0.0.1', port)
    bound_port = server.server_address[1]

    print(f'🔐 Nutcracker running at http://localhost:{bound_port}', flush=True)
    print('   Press Ctrl+C to quit.', flush=True)

    if is_headless():
        print(f'   Headless environment detected. Serving API at http://localhost:{bound_port} without GUI.', flush=True)
    else:
        threading.Thread(target=open_browser, args=(bound_port,), daemon=True).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nShutting down...')
        server.shutdown()

if __name__ == '__main__':
    main()
