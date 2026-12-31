#!/usr/bin/env python3
"""
Nutcracker — API Key Manager
Local HTTP server backend with AES-256-GCM encryption.
"""

import base64
import functools
import http.server
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    CRYPTO_OK = True
except ImportError:
    CRYPTO_OK = False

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
MIN_PASSWORD_LEN = 8
MAX_BODY_BYTES = 10 * 1024 * 1024
EXPORT_FORMAT = 'nutcracker-encrypted-export'
EXPORT_VERSION = 1
# Kept in sync with the meta tag in src/renderer/index.html and
# app.security.csp in src-tauri/tauri.conf.json.
CSP_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self' ipc: http://ipc.localhost"
)
STATIC_EXTENSIONS = {'.css', '.js', '.png', '.ico', '.svg', '.jpg', '.jpeg', '.webp'}

# Serializes every read-modify-write flow on the vault so concurrent requests
# (e.g. rapid favorite/copy updates) cannot overwrite each other.
_VAULT_LOCK = threading.RLock()

def _serialized(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with _VAULT_LOCK:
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

def encrypt(plaintext: str, key: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode('utf-8'), None)
    return nonce + ct  # nonce(12) + ciphertext+tag(len+16)

def decrypt(blob: bytes, key: bytes) -> str:
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(key).decrypt(nonce, ct, None).decode('utf-8')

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

def _write_vault_bytes(blob: bytes, exclusive: bool = False):
    # Create the directory and temp file next to the actual vault file so that
    # setting NUTCRACKER_VAULT_FILE to another directory/partition still works
    # (the final replace/link stays on the same filesystem).
    v_file = get_vault_file()
    v_dir = v_file.parent
    v_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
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

@_serialized
def create_vault(password: str) -> dict:
    if not password:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Password required')
    if len(password) < MIN_PASSWORD_LEN:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Password must be at least 8 characters.')
    if vault_exists():
        return error_response(ErrorCode.ALREADY_EXISTS, 'Vault already exists. Unlock it instead of creating a new one.')
    try:
        salt = secrets.token_bytes(SALT_BYTES)
        key  = derive_key(password, salt)
        payload = json.dumps({'entries': []})
        encrypted = encrypt(payload, key)
        _write_vault_bytes(salt + encrypted, exclusive=True)
        return {'ok': True}
    except FileExistsError:
        return error_response(ErrorCode.ALREADY_EXISTS, 'Vault already exists. Unlock it instead of creating a new one.')
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, str(e))

@_serialized
def unlock_vault(password: str) -> dict:
    if not password:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Password required')
    if not vault_exists():
        return error_response(ErrorCode.VAULT_NOT_FOUND, 'Vault file not found.')
    try:
        raw = get_vault_file().read_bytes()
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, f'Failed to read vault file: {e}')

    if len(raw) < SALT_BYTES + 12 + 16:
        return error_response(ErrorCode.VAULT_CORRUPTED, 'Corrupted vault file (too short).')

    salt = raw[:SALT_BYTES]
    blob = raw[SALT_BYTES:]
    try:
        key = derive_key(password, salt)
        text = decrypt(blob, key)
    except Exception:
        return error_response(ErrorCode.AUTH_FAILED, 'Wrong master password or corrupted vault.')

    try:
        data = json.loads(text)
        return {'ok': True, 'data': data}
    except Exception:
        return error_response(ErrorCode.VAULT_CORRUPTED, 'Corrupted vault payload: invalid JSON.')

@_serialized
def save_vault(password: str, data: dict) -> dict:
    if not password:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Password required')
    if not isinstance(data, dict) or not isinstance(data.get('entries'), list):
        return error_response(
            ErrorCode.INVALID_ARGUMENT,
            'Vault data must be an object with an "entries" list.',
        )
    if not vault_exists():
        return error_response(ErrorCode.VAULT_NOT_FOUND, 'Vault file not found.')
    try:
        raw = get_vault_file().read_bytes()
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, f'Failed to read vault file: {e}')

    if len(raw) < SALT_BYTES + 12 + 16:
        return error_response(ErrorCode.VAULT_CORRUPTED, 'Corrupted vault file.')

    salt = raw[:SALT_BYTES]
    blob = raw[SALT_BYTES:]
    try:
        key = derive_key(password, salt)
        # Verify the supplied password against the existing ciphertext before
        # overwriting, otherwise a wrong password would silently re-key the
        # vault and permanently lock the user out.
        decrypt(blob, key)
    except Exception:
        return error_response(ErrorCode.AUTH_FAILED, 'Wrong master password.')

    try:
        text = json.dumps(data)
        encrypted = encrypt(text, key)
        _write_vault_bytes(salt + encrypted)
        return {'ok': True}
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, str(e))

@_serialized
def change_password(old_pw: str, new_pw: str) -> dict:
    if not old_pw or not new_pw:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Both old and new passwords are required.')
    if len(new_pw) < MIN_PASSWORD_LEN:
        return error_response(ErrorCode.INVALID_ARGUMENT, 'New password must be at least 8 characters.')
    if not vault_exists():
        return error_response(ErrorCode.VAULT_NOT_FOUND, 'Vault file not found.')
    try:
        raw = get_vault_file().read_bytes()
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, f'Failed to read vault file: {e}')

    if len(raw) < SALT_BYTES + 12 + 16:
        return error_response(ErrorCode.VAULT_CORRUPTED, 'Corrupted vault file.')

    old_salt = raw[:SALT_BYTES]
    old_blob = raw[SALT_BYTES:]
    try:
        old_key = derive_key(old_pw, old_salt)
        text = decrypt(old_blob, old_key)
    except Exception:
        return error_response(ErrorCode.AUTH_FAILED, 'Wrong current password.')

    try:
        new_salt = secrets.token_bytes(SALT_BYTES)
        new_key  = derive_key(new_pw, new_salt)
        _write_vault_bytes(new_salt + encrypt(text, new_key))
        return {'ok': True}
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
        return error_response(ErrorCode.INVALID_ARGUMENT, 'Export passphrase must be at least 8 characters.')
    if not vault_exists():
        return error_response(ErrorCode.VAULT_NOT_FOUND, 'Vault file not found.')
    try:
        raw = get_vault_file().read_bytes()
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, f'Failed to read vault file: {e}')

    if len(raw) < SALT_BYTES + NONCE_BYTES + 16:
        return error_response(ErrorCode.VAULT_CORRUPTED, 'Corrupted vault file.')

    salt = raw[:SALT_BYTES]
    blob = raw[SALT_BYTES:]
    try:
        key = derive_key(password, salt)
        text = decrypt(blob, key)
    except Exception:
        return error_response(ErrorCode.AUTH_FAILED, 'Wrong master password.')

    try:
        if encrypted:
            # A blank passphrase reuses the already-verified master password.
            output = build_encrypted_export(text, passphrase or password)
        else:
            output = text
        target = Path(export_path).expanduser().resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        # Exports contain either raw API keys or an encrypted payload: create
        # with owner-only 0600 permissions (and tighten pre-existing files).
        fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(output)
        return {'ok': True, 'encrypted': bool(encrypted)}
    except Exception as e:
        return error_response(ErrorCode.INTERNAL_ERROR, str(e))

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

        elif path == '/api/app/quit':
            self.send_json({'ok': True})
            threading.Thread(target=lambda: (time.sleep(0.3), os._exit(0))).start()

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

    if not CRYPTO_OK:
        print('ERROR: cryptography package not installed.')
        print('Run: python3 -m pip install cryptography --user')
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
