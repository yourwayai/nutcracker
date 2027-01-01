#!/usr/bin/env python3
"""
Integration tests for Nutcracker's HTTP server API endpoints.
Spins up an isolated server instance with a temporary vault directory.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]

class TestServerAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.mkdtemp(prefix="nutcracker_test_")
        cls.vault_dir = Path(cls.temp_dir) / ".nutcracker"
        cls.vault_file = cls.vault_dir / "vault.enc"
        cls.port = find_free_port()

        cls.env = os.environ.copy()
        cls.env["NUTCRACKER_VAULT_DIR"] = str(cls.vault_dir)
        cls.env["NUTCRACKER_VAULT_FILE"] = str(cls.vault_file)
        cls.env["NUTCRACKER_PORT"] = str(cls.port)
        cls.env["PYTHONPATH"] = str(PROJECT_ROOT)
        # Prevent opening browser during tests
        cls.env["NUTCRACKER_NO_BROWSER"] = "1"

        # Start server subprocess
        cmd = [sys.executable, str(PROJECT_ROOT / "src" / "server.py")]
        cls.proc = subprocess.Popen(
            cmd,
            env=cls.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # Wait for server to be ready
        base_url = f"http://127.0.0.1:{cls.port}"
        cls.base_url = base_url
        ready = False
        for _ in range(30):
            try:
                req = urllib.request.Request(
                    f"{base_url}/api/vault/exists",
                    data=b"{}",
                    headers={"Content-Type": "application/json"}
                )
                with urllib.request.urlopen(req, timeout=1) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.15)
        
        if not ready:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=2)
            except Exception:
                cls.proc.kill()
                cls.proc.wait(timeout=2)
            if cls.proc.stdout:
                cls.proc.stdout.close()
            if cls.proc.stderr:
                cls.proc.stderr.close()
            shutil.rmtree(cls.temp_dir, ignore_errors=True)
            raise RuntimeError("Failed to start Nutcracker server for tests")

    @classmethod
    def tearDownClass(cls):
        try:
            cls.proc.terminate()
            cls.proc.wait(timeout=2)
        except Exception:
            cls.proc.kill()
            cls.proc.wait(timeout=2)
        if cls.proc.stdout:
            cls.proc.stdout.close()
        if cls.proc.stderr:
            cls.proc.stderr.close()
        shutil.rmtree(cls.temp_dir, ignore_errors=True)

    def _post(self, path, payload):
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode('utf-8'),
            headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            return json.loads(e.read().decode('utf-8'))

    def test_00_port_and_vault_isolation(self):
        # Verify /api/status reports the isolated temporary vault path and allocated dynamic port
        req = urllib.request.Request(f"{self.base_url}/api/status")
        with urllib.request.urlopen(req, timeout=5) as resp:
            status_data = json.loads(resp.read().decode('utf-8'))

        self.assertEqual(status_data.get("vault_path"), str(self.vault_file))
        self.assertEqual(status_data.get("port"), self.port)

        # Verify that the user's home vault path ~/.nutcracker/vault.enc is not touched
        home_vault = Path.home() / ".nutcracker" / "vault.enc"
        self.assertNotEqual(Path(status_data.get("vault_path")), home_vault)

    def test_01_vault_not_exists_initially(self):
        res = self._post("/api/vault/exists", {})
        self.assertTrue(res.get("ok"))
        self.assertFalse(res.get("exists"))

    def test_02_create_vault(self):
        res = self._post("/api/vault/create", {"password": "TestPassword123!"})
        self.assertTrue(res.get("ok"), f"Create failed: {res}")
        self.assertTrue(self.vault_file.exists())

        # Verify exists is now True
        res_exists = self._post("/api/vault/exists", {})
        self.assertTrue(res_exists.get("exists"))

    def test_03_unlock_vault(self):
        # Wrong password
        res_wrong = self._post("/api/vault/unlock", {"password": "WrongPassword"})
        self.assertFalse(res_wrong.get("ok"))
        self.assertIn("Wrong master password", res_wrong.get("error", ""))

        # Correct password
        res_ok = self._post("/api/vault/unlock", {"password": "TestPassword123!"})
        self.assertTrue(res_ok.get("ok"))
        self.assertIn("entries", res_ok.get("data", {}))
        self.assertEqual(res_ok["data"]["entries"], [])

    def test_04_save_and_retrieve_entries(self):
        sample_entries = [
            {
                "id": "item_1",
                "title": "OpenAI Production",
                "key": "sk-proj-prod1234567890",
                "category": "OpenAI",
                "notes": "Production GPT-4o key"
            },
            {
                "id": "item_2",
                "title": "Anthropic Claude Key",
                "key": "sk-ant-api03-testkey",
                "category": "Anthropic",
                "notes": "Testing Claude 3.5 Sonnet"
            }
        ]
        save_res = self._post("/api/vault/save", {
            "password": "TestPassword123!",
            "data": {"entries": sample_entries}
        })
        self.assertTrue(save_res.get("ok"))

        # Unlock and verify saved items
        unlock_res = self._post("/api/vault/unlock", {"password": "TestPassword123!"})
        self.assertTrue(unlock_res.get("ok"))
        entries = unlock_res["data"]["entries"]
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["title"], "OpenAI Production")
        self.assertEqual(entries[1]["key"], "sk-ant-api03-testkey")

    def test_05_change_password(self):
        change_res = self._post("/api/vault/change_password", {
            "old_password": "TestPassword123!",
            "new_password": "NewSecretPassword888!"
        })
        self.assertTrue(change_res.get("ok"), f"Password change failed: {change_res}")

        # Old password must now fail
        res_old = self._post("/api/vault/unlock", {"password": "TestPassword123!"})
        self.assertFalse(res_old.get("ok"))

        # New password must succeed and contain all previous entries
        res_new = self._post("/api/vault/unlock", {"password": "NewSecretPassword888!"})
        self.assertTrue(res_new.get("ok"))
        self.assertEqual(len(res_new["data"]["entries"]), 2)

    def test_06_export_vault(self):
        export_path = Path(self.temp_dir) / "exported_vault.json"
        export_res = self._post("/api/vault/export", {
            "password": "NewSecretPassword888!",
            "path": str(export_path)
        })
        self.assertTrue(export_res.get("ok"))
        self.assertTrue(export_path.exists())

        with open(export_path, encoding="utf-8") as f:
            exported_data = json.load(f)
        self.assertEqual(len(exported_data.get("entries", [])), 2)

    def test_07_headless_auto_detection(self):
        from unittest.mock import MagicMock, patch

        from src.server import is_headless

        # Test explicit NUTCRACKER_NO_BROWSER
        with patch.dict(os.environ, {"NUTCRACKER_NO_BROWSER": "1"}, clear=False):
            self.assertTrue(is_headless())

        # Test explicit NUTCRACKER_HEADLESS
        with patch.dict(os.environ, {"NUTCRACKER_HEADLESS": "true"}, clear=False):
            self.assertTrue(is_headless())

        # Test CI environment variable
        with patch.dict(os.environ, {"CI": "true", "NUTCRACKER_NO_BROWSER": "", "NUTCRACKER_HEADLESS": ""}, clear=False):
            self.assertTrue(is_headless())

        # Test GITHUB_ACTIONS environment variable
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "NUTCRACKER_NO_BROWSER": "", "NUTCRACKER_HEADLESS": ""}, clear=False):
            self.assertTrue(is_headless())

        # Test non-macOS headless environment without display (DISPLAY and WAYLAND_DISPLAY absent)
        clean_env = {k: v for k, v in os.environ.items() if k not in (
            "NUTCRACKER_NO_BROWSER", "NUTCRACKER_HEADLESS", "CI", "GITHUB_ACTIONS", "GITLAB_CI",
            "TRAVIS", "CIRCLECI", "CONTINUOUS_INTEGRATION", "DISPLAY", "WAYLAND_DISPLAY"
        )}
        with patch.dict(os.environ, clean_env, clear=True):
            with patch("sys.platform", "linux"):
                self.assertTrue(is_headless())

        # Test non-interactive stdin pipe / non-tty
        with patch.dict(os.environ, clean_env, clear=True):
            with patch("sys.platform", "darwin"):
                mock_stdin = MagicMock()
                mock_stdin.isatty.return_value = False
                with patch("sys.stdin", mock_stdin):
                    self.assertTrue(is_headless())

    def test_08_cli_headless_flag_and_log(self):
        # Test starting server with --headless CLI flag and check stdout output
        headless_port = find_free_port()
        temp_dir = tempfile.mkdtemp(prefix="nutcracker_headless_test_")
        try:
            env = os.environ.copy()
            env["NUTCRACKER_PORT"] = str(headless_port)
            env["NUTCRACKER_VAULT_DIR"] = str(Path(temp_dir) / ".nutcracker")
            env["PYTHONUNBUFFERED"] = "1"
            # Clear explicit no-browser env var to ensure --headless CLI flag triggers it
            env.pop("NUTCRACKER_NO_BROWSER", None)
            env.pop("NUTCRACKER_HEADLESS", None)

            proc = subprocess.Popen(
                [sys.executable, "-u", str(PROJECT_ROOT / "src" / "server.py"), "--headless", "--port", str(headless_port)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            # Wait for server to be ready
            url = f"http://127.0.0.1:{headless_port}/api/status"
            server_ready = False
            for _ in range(30):
                try:
                    with urllib.request.urlopen(url, timeout=0.5) as resp:
                        if resp.status == 200:
                            server_ready = True
                            break
                except Exception:
                    time.sleep(0.1)

            self.assertTrue(server_ready, "Server failed to start in --headless mode")

            # Terminate and inspect output
            proc.terminate()
            stdout, stderr = proc.communicate(timeout=2)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

            self.assertIn("Headless environment detected", stdout)
            self.assertIn("without GUI", stdout)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_09_api_standardized_error_codes(self):
        # 1. AUTH_FAILED
        res_wrong_pw = self._post("/api/vault/unlock", {"password": "IncorrectPassword999!"})
        self.assertFalse(res_wrong_pw.get("ok"))
        self.assertEqual(res_wrong_pw.get("code"), "AUTH_FAILED")
        self.assertIn("Wrong master password", res_wrong_pw.get("error", ""))

        res_wrong_change = self._post("/api/vault/change_password", {
            "old_password": "IncorrectPassword999!",
            "new_password": "ValidNewPassword123!"
        })
        self.assertFalse(res_wrong_change.get("ok"))
        self.assertEqual(res_wrong_change.get("code"), "AUTH_FAILED")

        res_wrong_export = self._post("/api/vault/export", {
            "password": "IncorrectPassword999!",
            "path": "/tmp/test_export.json"
        })
        self.assertFalse(res_wrong_export.get("ok"))
        self.assertEqual(res_wrong_export.get("code"), "AUTH_FAILED")

        # 2. INVALID_ARGUMENT
        res_empty_create = self._post("/api/vault/create", {"password": ""})
        self.assertFalse(res_empty_create.get("ok"))
        self.assertEqual(res_empty_create.get("code"), "INVALID_ARGUMENT")

        res_empty_unlock = self._post("/api/vault/unlock", {"password": ""})
        self.assertFalse(res_empty_unlock.get("ok"))
        self.assertEqual(res_empty_unlock.get("code"), "INVALID_ARGUMENT")

        res_missing_change = self._post("/api/vault/change_password", {"old_password": "foo"})
        self.assertFalse(res_missing_change.get("ok"))
        self.assertEqual(res_missing_change.get("code"), "INVALID_ARGUMENT")

        # Invalid JSON payload
        req_bad_json = urllib.request.Request(
            f"{self.base_url}/api/vault/unlock",
            data=b"not valid json {{{",
            headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req_bad_json, timeout=5) as resp:
                bad_json_res = json.loads(resp.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            bad_json_res = json.loads(e.read().decode('utf-8'))
        self.assertFalse(bad_json_res.get("ok"))
        self.assertEqual(bad_json_res.get("code"), "INVALID_ARGUMENT")

        # 3. UNKNOWN_ENDPOINT
        res_unknown = self._post("/api/unknown_endpoint", {})
        self.assertFalse(res_unknown.get("ok"))
        self.assertEqual(res_unknown.get("code"), "UNKNOWN_ENDPOINT")

        # 4. VAULT_NOT_FOUND (via direct server function with isolated temp dir)
        from src.server import ErrorCode, unlock_vault
        with tempfile.TemporaryDirectory() as tmp:
            nonexistent_vault = Path(tmp) / "missing_dir" / "missing_vault.enc"
            with unittest.mock.patch.dict(os.environ, {"NUTCRACKER_VAULT_FILE": str(nonexistent_vault)}):
                res_not_found = unlock_vault("SomePassword123!")
                self.assertFalse(res_not_found.get("ok"))
                self.assertEqual(res_not_found.get("code"), ErrorCode.VAULT_NOT_FOUND)

        # 5. VAULT_CORRUPTED (via direct server function with truncated file)
        with tempfile.TemporaryDirectory() as tmp:
            corrupted_file = Path(tmp) / "corrupted.enc"
            corrupted_file.write_bytes(b"short bytes")
            with unittest.mock.patch.dict(os.environ, {"NUTCRACKER_VAULT_FILE": str(corrupted_file)}):
                res_corrupted = unlock_vault("SomePassword123!")
                self.assertFalse(res_corrupted.get("ok"))
                self.assertEqual(res_corrupted.get("code"), ErrorCode.VAULT_CORRUPTED)


    def test_10_save_requires_valid_password_and_export_is_private(self):
        # Saving with a wrong password must be rejected and must NOT re-key the vault
        res_wrong_save = self._post("/api/vault/save", {
            "password": "WrongPassword999!",
            "data": {"entries": [{"id": "evil", "title": "overwrite"}]}
        })
        self.assertFalse(res_wrong_save.get("ok"))
        self.assertEqual(res_wrong_save.get("code"), "AUTH_FAILED")

        # Original password still unlocks and previous data is intact
        res_unlock = self._post("/api/vault/unlock", {"password": "NewSecretPassword888!"})
        self.assertTrue(res_unlock.get("ok"))
        self.assertEqual(len(res_unlock["data"]["entries"]), 2)
        self.assertEqual(res_unlock["data"]["entries"][0]["title"], "OpenAI Production")

        # Saving with the correct password still works
        res_ok_save = self._post("/api/vault/save", {
            "password": "NewSecretPassword888!",
            "data": res_unlock["data"]
        })
        self.assertTrue(res_ok_save.get("ok"))

        # Plaintext export must be owner-only (0600)
        export_path = Path(self.temp_dir) / "exported_private.json"
        export_res = self._post("/api/vault/export", {
            "password": "NewSecretPassword888!",
            "path": str(export_path)
        })
        self.assertTrue(export_res.get("ok"))
        self.assertEqual(export_path.stat().st_mode & 0o777, 0o600)


    def test_11_password_policy_and_request_hardening(self):
        import http.client

        # Backend enforces minimum password length on create/change
        res_short_create = self._post("/api/vault/create", {"password": "short"})
        self.assertFalse(res_short_create.get("ok"))
        self.assertEqual(res_short_create.get("code"), "INVALID_ARGUMENT")
        # The minimum is 10 characters: nine are rejected by the policy.
        res_nine = self._post("/api/vault/create", {"password": "Abcdefgh1"})
        self.assertEqual(res_nine.get("code"), "INVALID_ARGUMENT")
        self.assertIn("at least 10", res_nine.get("error", ""))

        res_short_change = self._post("/api/vault/change_password", {
            "old_password": "NewSecretPassword888!",
            "new_password": "short",
        })
        self.assertFalse(res_short_change.get("ok"))
        self.assertEqual(res_short_change.get("code"), "INVALID_ARGUMENT")

        # Cross-site Origin is rejected with 403 FORBIDDEN
        req_bad_origin = urllib.request.Request(
            f"{self.base_url}/api/vault/exists",
            data=b"{}",
            headers={"Content-Type": "application/json", "Origin": "http://evil.example"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req_bad_origin, timeout=5)
        self.assertEqual(ctx.exception.code, 403)
        bad_origin_body = json.loads(ctx.exception.read().decode("utf-8"))
        self.assertEqual(bad_origin_body.get("code"), "FORBIDDEN")

        # Cross-site preflight is rejected as well
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("OPTIONS", "/api/vault/unlock", headers={"Origin": "http://evil.example"})
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 403)
            self.assertIsNone(resp.getheader("Access-Control-Allow-Origin"))

            # DNS-rebinding Host header is rejected
            conn.request("POST", "/api/vault/exists", body=b"{}",
                         headers={"Host": "evil.example", "Content-Type": "application/json"})
            resp2 = conn.getresponse()
            resp2.read()
            self.assertEqual(resp2.status, 403)
        finally:
            conn.close()

        # Static file resolver refuses path traversal outside renderer dir
        from src.server import NutcrackerHandler
        self.assertIsNone(NutcrackerHandler._resolve_static("../../etc/passwd.css"))
        self.assertIsNotNone(NutcrackerHandler._resolve_static("style.css"))


    def test_12_encrypted_export_format(self):
        import base64

        from src.server import decrypt, derive_key

        encrypted_path = Path(self.temp_dir) / "exported_vault.ncexport"
        res = self._post("/api/vault/export", {
            "password": "NewSecretPassword888!",
            "path": str(encrypted_path),
            "encrypted": True,
            "passphrase": "ExportPassphrase123!",
        })
        self.assertTrue(res.get("ok"), f"Encrypted export failed: {res}")
        self.assertTrue(res.get("encrypted"))
        self.assertEqual(encrypted_path.stat().st_mode & 0o777, 0o600)

        raw = encrypted_path.read_text(encoding="utf-8")
        # Ciphertext must not leak any plaintext secret or platform name.
        self.assertNotIn("sk-ant-api03-testkey", raw)
        self.assertNotIn("OpenAI Production", raw)

        envelope = json.loads(raw)
        self.assertEqual(envelope["format"], "nutcracker-encrypted-export")
        self.assertEqual(envelope["version"], 1)
        self.assertEqual(envelope["kdf"], "pbkdf2-sha256")
        self.assertEqual(envelope["iterations"], 310_000)
        self.assertEqual(envelope["cipher"], "aes-256-gcm")

        salt = base64.b64decode(envelope["salt"])
        nonce = base64.b64decode(envelope["nonce"])
        ciphertext = base64.b64decode(envelope["ciphertext"])
        self.assertEqual(len(salt), 32)
        self.assertEqual(len(nonce), 12)

        key = derive_key("ExportPassphrase123!", salt)
        plaintext = decrypt(nonce + ciphertext, key)
        data = json.loads(plaintext)
        self.assertEqual(len(data["entries"]), 2)
        self.assertEqual(data["entries"][0]["title"], "OpenAI Production")

        # Wrong passphrase cannot decrypt the export.
        wrong_key = derive_key("WrongExportPassphrase!", salt)
        with self.assertRaises(Exception):
            decrypt(nonce + ciphertext, wrong_key)

        # Blank passphrase falls back to the master password.
        fallback_path = Path(self.temp_dir) / "exported_master.ncexport"
        res_fb = self._post("/api/vault/export", {
            "password": "NewSecretPassword888!",
            "path": str(fallback_path),
            "encrypted": True,
        })
        self.assertTrue(res_fb.get("ok"), f"Fallback export failed: {res_fb}")
        env2 = json.loads(fallback_path.read_text(encoding="utf-8"))
        key2 = derive_key("NewSecretPassword888!", base64.b64decode(env2["salt"]))
        plain2 = decrypt(base64.b64decode(env2["nonce"]) + base64.b64decode(env2["ciphertext"]), key2)
        self.assertEqual(len(json.loads(plain2)["entries"]), 2)

        # Short export passphrase is rejected.
        res_short = self._post("/api/vault/export", {
            "password": "NewSecretPassword888!",
            "path": str(Path(self.temp_dir) / "short.ncexport"),
            "encrypted": True,
            "passphrase": "short",
        })
        self.assertFalse(res_short.get("ok"))
        self.assertEqual(res_short.get("code"), "INVALID_ARGUMENT")

        # Wrong master password is rejected for encrypted exports too.
        res_wrong = self._post("/api/vault/export", {
            "password": "WrongPassword999!",
            "path": str(Path(self.temp_dir) / "wrong.ncexport"),
            "encrypted": True,
            "passphrase": "ExportPassphrase123!",
        })
        self.assertFalse(res_wrong.get("ok"))
        self.assertEqual(res_wrong.get("code"), "AUTH_FAILED")


    def test_13_create_vault_refuses_to_overwrite(self):
        res = self._post("/api/vault/create", {"password": "OverwriteAttempt123!"})
        self.assertFalse(res.get("ok"))
        self.assertEqual(res.get("code"), "ALREADY_EXISTS")

        # Original password must still unlock and the data must be intact.
        unlock = self._post("/api/vault/unlock", {"password": "NewSecretPassword888!"})
        self.assertTrue(unlock.get("ok"))
        self.assertEqual(len(unlock["data"]["entries"]), 2)

        # The attempted new password must not have been applied.
        res_new = self._post("/api/vault/unlock", {"password": "OverwriteAttempt123!"})
        self.assertFalse(res_new.get("ok"))
        self.assertEqual(res_new.get("code"), "AUTH_FAILED")

    def test_14_static_images_served_with_security_headers(self):
        with urllib.request.urlopen(f"{self.base_url}/app-cover.png", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("Content-Type"), "image/png")
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertGreater(len(resp.read()), 0)

        # Path traversal attempts with a whitelisted suffix are still refused.
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"{self.base_url}/..%2f..%2fserver.png", timeout=5)
        self.assertEqual(ctx.exception.code, 404)

    def test_15_write_vault_supports_custom_directories(self):
        from src.server import create_vault, unlock_vault

        with tempfile.TemporaryDirectory() as tmp:
            target_dir = Path(tmp) / "other" / "nested"
            vault_file = target_dir / "custom-vault.enc"
            with unittest.mock.patch.dict(os.environ, {
                "NUTCRACKER_VAULT_FILE": str(vault_file),
                "NUTCRACKER_VAULT_DIR": str(Path(tmp) / "unused-dir"),
            }):
                res = create_vault("CrossDirPassword123!")
                self.assertTrue(res.get("ok"), f"create failed: {res}")
                self.assertTrue(vault_file.exists())
                self.assertEqual(vault_file.stat().st_mode & 0o777, 0o600)

                unlocked = unlock_vault("CrossDirPassword123!")
                self.assertTrue(unlocked.get("ok"))

                leftovers = [p.name for p in target_dir.iterdir() if ".tmp." in p.name]
                self.assertEqual(leftovers, [])

                again = create_vault("AnotherPassword123!")
                self.assertEqual(again.get("code"), "ALREADY_EXISTS")

    def test_16_api_validation_query_stripping_and_security_headers(self):
        # save_vault rejects malformed data payloads.
        for bad_data in ([], "nope", {"entries": "not-a-list"}, {"entries": {}}, {}):
            res = self._post("/api/vault/save", {
                "password": "NewSecretPassword888!",
                "data": bad_data,
            })
            self.assertFalse(res.get("ok"), f"malformed data accepted: {bad_data!r}")
            self.assertEqual(res.get("code"), "INVALID_ARGUMENT")

        # Non-object JSON body is rejected with 400.
        req = urllib.request.Request(
            f"{self.base_url}/api/vault/exists",
            data=b"[]",
            headers={"Content-Type": "application/json"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 400)
        body = json.loads(ctx.exception.read().decode("utf-8"))
        self.assertEqual(body.get("code"), "INVALID_ARGUMENT")

        # Query strings on POST endpoints are stripped before routing.
        unlock = self._post("/api/vault/unlock", {"password": "NewSecretPassword888!"})
        save_res = self._post("/api/vault/save?foo=bar&x=1", {
            "password": "NewSecretPassword888!",
            "data": unlock["data"],
        })
        self.assertTrue(save_res.get("ok"), f"save with query string failed: {save_res}")

        # API responses carry no-store + nosniff.
        with urllib.request.urlopen(f"{self.base_url}/api/status", timeout=5) as resp:
            self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")

        # HTML responses carry a CSP header and nosniff, and cannot be framed.
        with urllib.request.urlopen(f"{self.base_url}/", timeout=5) as resp:
            csp = resp.headers.get("Content-Security-Policy") or ""
            self.assertIn("default-src 'self'", csp)
            self.assertIn("script-src 'self'", csp)
            self.assertIn("frame-ancestors 'none'", csp)
            self.assertIn("object-src 'none'", csp)
            self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")

    def test_17_concurrent_saves_are_serialized(self):
        import concurrent.futures

        unlock = self._post("/api/vault/unlock", {"password": "NewSecretPassword888!"})
        self.assertTrue(unlock.get("ok"))
        base_entries = unlock["data"]["entries"]

        def do_save(i):
            payload = {
                "entries": base_entries + [{"id": f"concurrent_{i}", "title": f"Concurrent {i}"}]
            }
            return self._post("/api/vault/save", {
                "password": "NewSecretPassword888!",
                "data": payload,
            })

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(do_save, range(4)))
        self.assertTrue(all(r.get("ok") for r in results), results)

        final = self._post("/api/vault/unlock", {"password": "NewSecretPassword888!"})
        self.assertTrue(final.get("ok"))
        entries = final["data"]["entries"]
        self.assertEqual(len(entries), len(base_entries) + 1)
        self.assertTrue(any(str(e.get("id", "")).startswith("concurrent_") for e in entries))

        # Restore the original payload for any later tests.
        restore = self._post("/api/vault/save", {
            "password": "NewSecretPassword888!",
            "data": {"entries": base_entries},
        })
        self.assertTrue(restore.get("ok"))


    def test_18_import_encrypted_export_and_json(self):
        # Export current vault (2 entries) encrypted with an independent passphrase.
        export_path = Path(self.temp_dir) / "import_source.ncexport"
        res = self._post("/api/vault/export", {
            "password": "NewSecretPassword888!",
            "path": str(export_path),
            "encrypted": True,
            "passphrase": "ExportPassphrase123!",
        })
        self.assertTrue(res.get("ok"))
        envelope_text = export_path.read_text(encoding="utf-8")

        base = self._post("/api/vault/unlock", {"password": "NewSecretPassword888!"})
        original_entries = base["data"]["entries"]

        # Replace vault contents with a single different entry.
        res_save = self._post("/api/vault/save", {
            "password": "NewSecretPassword888!",
            "data": {"entries": [
                {"id": "solo", "platform": "GitHub", "label": "Only", "value": "ghp_solo", "category": "Dev"}
            ]},
        })
        self.assertTrue(res_save.get("ok"))

        # Merge import of the encrypted export adds the 2 original entries.
        res_import = self._post("/api/vault/import", {
            "password": "NewSecretPassword888!",
            "payload": envelope_text,
            "mode": "merge",
            "passphrase": "ExportPassphrase123!",
        })
        self.assertTrue(res_import.get("ok"), res_import)
        self.assertEqual(res_import.get("format"), "ncexport")
        self.assertEqual(res_import.get("imported"), 2)
        self.assertEqual(res_import.get("total"), 3)

        # Re-importing the same file skips duplicates.
        res_again = self._post("/api/vault/import", {
            "password": "NewSecretPassword888!",
            "payload": envelope_text,
            "mode": "merge",
            "passphrase": "ExportPassphrase123!",
        })
        self.assertTrue(res_again.get("ok"))
        self.assertEqual(res_again.get("imported"), 0)
        self.assertEqual(res_again.get("skipped"), 2)
        self.assertEqual(res_again.get("total"), 3)

        # Replace mode with a plain JSON payload (legacy title/key aliases supported).
        json_payload = json.dumps({"entries": [
            {"title": "JSON Key", "key": "sk-from-json", "category": "AI", "notes": "imported"},
            {"platform": "Stripe", "label": "Live", "value": "sk_live_123"},
        ]})
        res_replace = self._post("/api/vault/import", {
            "password": "NewSecretPassword888!",
            "payload": json_payload,
            "mode": "replace",
        })
        self.assertTrue(res_replace.get("ok"), res_replace)
        self.assertEqual(res_replace.get("format"), "json")
        self.assertEqual(res_replace.get("imported"), 2)
        self.assertEqual(res_replace.get("total"), 2)

        unlocked = self._post("/api/vault/unlock", {"password": "NewSecretPassword888!"})
        entries = unlocked["data"]["entries"]
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["value"], "sk-from-json")
        self.assertEqual(entries[0]["label"], "JSON Key")
        self.assertEqual(entries[0]["category"], "AI")
        self.assertEqual(entries[1]["platform"], "Stripe")
        self.assertEqual(entries[1]["category"], "Payment")

        # Restore the original entries for later tests.
        res_restore = self._post("/api/vault/save", {
            "password": "NewSecretPassword888!",
            "data": {"entries": original_entries},
        })
        self.assertTrue(res_restore.get("ok"))

    def test_19_import_env_file(self):
        env_text = (
            "# API keys for local dev\n"
            "\n"
            "OPENAI_API_KEY=sk-env-openai\n"
            "ANTHROPIC_API_KEY='sk-env-ant'\n"
            "export GITHUB_TOKEN=ghp_env_token # personal\n"
            "MISTRAL_API_KEY=\"m-env-123\"\n"
            "CUSTOM_THING=value123\n"
            "NOT_A_PAIR\n"
        )
        res = self._post("/api/vault/import", {
            "password": "NewSecretPassword888!",
            "payload": env_text,
            "mode": "merge",
        })
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(res.get("format"), "env")
        self.assertEqual(res.get("imported"), 5)
        self.assertEqual(res.get("skipped"), 1)
        self.assertEqual(res.get("total"), 7)

        unlocked = self._post("/api/vault/unlock", {"password": "NewSecretPassword888!"})
        entries = unlocked["data"]["entries"]
        by_label = {e.get("label", e.get("title")): e for e in entries}
        self.assertEqual(by_label["OPENAI_API_KEY"]["platform"], "OpenAI")
        self.assertEqual(by_label["OPENAI_API_KEY"]["category"], "AI")
        self.assertEqual(by_label["ANTHROPIC_API_KEY"]["value"], "sk-env-ant")
        self.assertEqual(by_label["GITHUB_TOKEN"]["platform"], "GitHub")
        self.assertEqual(by_label["GITHUB_TOKEN"]["value"], "ghp_env_token")
        self.assertEqual(by_label["MISTRAL_API_KEY"]["value"], "m-env-123")
        self.assertEqual(by_label["CUSTOM_THING"]["platform"], "Custom")
        self.assertEqual(by_label["CUSTOM_THING"]["category"], "Other")

    def test_20_import_rejects_invalid_inputs(self):
        # Wrong vault password
        res = self._post("/api/vault/import", {"password": "WrongPass999!", "payload": "OPENAI_API_KEY=x"})
        self.assertFalse(res.get("ok"))
        self.assertEqual(res.get("code"), "AUTH_FAILED")

        # Empty payload
        res = self._post("/api/vault/import", {"password": "NewSecretPassword888!", "payload": "   "})
        self.assertEqual(res.get("code"), "INVALID_ARGUMENT")

        # Invalid JSON / JSON without entries
        res = self._post("/api/vault/import", {"password": "NewSecretPassword888!", "payload": "{broken"})
        self.assertEqual(res.get("code"), "INVALID_ARGUMENT")
        res = self._post("/api/vault/import", {"password": "NewSecretPassword888!", "payload": "{\"foo\": 1}"})
        self.assertEqual(res.get("code"), "INVALID_ARGUMENT")

        # Bad mode / non-text payload
        res = self._post("/api/vault/import", {
            "password": "NewSecretPassword888!",
            "payload": "OPENAI_API_KEY=x",
            "mode": "bogus",
        })
        self.assertEqual(res.get("code"), "INVALID_ARGUMENT")
        res = self._post("/api/vault/import", {"password": "NewSecretPassword888!", "payload": 123})
        self.assertEqual(res.get("code"), "INVALID_ARGUMENT")

        # .env with no valid pairs
        res = self._post("/api/vault/import", {
            "password": "NewSecretPassword888!",
            "payload": "# only a comment\nNOPE\n",
        })
        self.assertEqual(res.get("code"), "INVALID_ARGUMENT")

        # Entries without values are rejected
        res = self._post("/api/vault/import", {
            "password": "NewSecretPassword888!",
            "payload": "{\"entries\": [{\"platform\": \"X\"}]}",
        })
        self.assertEqual(res.get("code"), "INVALID_ARGUMENT")

        # Encrypted export with wrong passphrase
        export_path = Path(self.temp_dir) / "import_source.ncexport"
        if export_path.exists():
            res = self._post("/api/vault/import", {
                "password": "NewSecretPassword888!",
                "payload": export_path.read_text(encoding="utf-8"),
                "passphrase": "WrongExportPassphrase!",
            })
            self.assertEqual(res.get("code"), "AUTH_FAILED")


    def test_21_argon2id_default_and_legacy_vault_migration(self):
        from src.server import (
            BACKUP_MAX_AGE_SECONDS,
            SALT_BYTES,
            VAULT_MAGIC,
            _decrypt_vault_blob,
            _derive_vault_key,
            _parse_vault_bytes,
            change_password,
            derive_key,
            encrypt,
            migrate_vault,
            unlock_vault,
        )

        # The server's vault is Argon2id by default and reports it via /api/status.
        self.assertEqual(self.vault_file.read_bytes()[:4], VAULT_MAGIC)
        with urllib.request.urlopen(f"{self.base_url}/api/status", timeout=5) as resp:
            status = json.loads(resp.read().decode("utf-8"))
        self.assertEqual(status.get("kdf"), "argon2id")

        # Build a legacy PBKDF2 vault in an isolated directory and unlock it.
        with tempfile.TemporaryDirectory() as tmp:
            legacy_file = Path(tmp) / "legacy.enc"
            salt = b"G" * SALT_BYTES
            key = derive_key("LegacyPassword123!", salt)
            payload = json.dumps({"entries": [{
                "id": "legacy1",
                "platform": "OpenAI",
                "label": "Old",
                "value": "sk-legacy",
                "category": "AI",
            }]})
            legacy_file.write_bytes(salt + encrypt(payload, key))
            legacy_bytes = legacy_file.read_bytes()

            with unittest.mock.patch.dict(os.environ, {"NUTCRACKER_VAULT_FILE": str(legacy_file)}):
                unlocked = unlock_vault("LegacyPassword123!")
                self.assertTrue(unlocked.get("ok"), unlocked)
                self.assertEqual(unlocked.get("kdf"), "pbkdf2-sha256")
                self.assertTrue(unlocked.get("needs_upgrade"))
                self.assertEqual(unlocked["data"]["entries"][0]["value"], "sk-legacy")

                # Wrong password must not migrate the vault.
                res = migrate_vault("WrongPassword123!")
                self.assertEqual(res.get("code"), "AUTH_FAILED")
                self.assertNotEqual(legacy_file.read_bytes()[:4], VAULT_MAGIC)

                migrated = migrate_vault("LegacyPassword123!")
                self.assertTrue(migrated.get("ok"), migrated)
                self.assertTrue(migrated.get("migrated"))
                self.assertEqual(migrated.get("kdf"), "argon2id")
                self.assertEqual(legacy_file.read_bytes()[:4], VAULT_MAGIC)

                # The snapshot taken before the rewrite is re-keyed: it holds the
                # upgraded Argon2id vault, never a copy under the legacy KDF.
                bak_file = Path(str(legacy_file) + ".bak")
                self.assertTrue(bak_file.exists())
                self.assertEqual(os.stat(bak_file).st_mode & 0o777, 0o600)
                self.assertEqual(bak_file.read_bytes()[:4], VAULT_MAGIC)
                self.assertEqual(bak_file.read_bytes(), legacy_file.read_bytes())
                self.assertNotEqual(bak_file.read_bytes(), legacy_bytes)

                # Data survives migration and the same password still unlocks.
                after = unlock_vault("LegacyPassword123!")
                self.assertTrue(after.get("ok"))
                self.assertEqual(after.get("kdf"), "argon2id")
                self.assertFalse(after.get("needs_upgrade"))
                self.assertEqual(after["data"]["entries"][0]["value"], "sk-legacy")
                self.assertEqual(unlock_vault("WrongPassword123!").get("code"), "AUTH_FAILED")

                # Second migration is a no-op.
                again = migrate_vault("LegacyPassword123!")
                self.assertTrue(again.get("ok"))
                self.assertFalse(again.get("migrated"))

                # A password change re-encrypts the snapshot: the superseded
                # password must not open it any more, the new one must.
                rotated = change_password("LegacyPassword123!", "RotatedPassword456!")
                self.assertTrue(rotated.get("ok"), rotated)
                snapshot = _parse_vault_bytes(bak_file.read_bytes())
                with self.assertRaises(Exception):
                    _decrypt_vault_blob(snapshot, _derive_vault_key("LegacyPassword123!", snapshot))
                kept = _decrypt_vault_blob(snapshot, _derive_vault_key("RotatedPassword456!", snapshot))
                self.assertIn("sk-legacy", kept)

                # Snapshots older than BACKUP_MAX_AGE_SECONDS are pruned on unlock.
                stale = time.time() - BACKUP_MAX_AGE_SECONDS - 3600
                os.utime(bak_file, (stale, stale))
                pruned = unlock_vault("RotatedPassword456!")
                self.assertTrue(pruned.get("ok"), pruned)
                self.assertFalse(bak_file.exists())

        # Unlocking the server vault reports Argon2id with no upgrade needed.
        res = self._post("/api/vault/unlock", {"password": "NewSecretPassword888!"})
        self.assertTrue(res.get("ok"))
        self.assertEqual(res.get("kdf"), "argon2id")
        self.assertFalse(res.get("needs_upgrade"))

        # Changing the password keeps the Argon2id vault format.
        res_change = self._post("/api/vault/change_password", {
            "old_password": "NewSecretPassword888!",
            "new_password": "NewSecretPassword888!",
        })
        self.assertTrue(res_change.get("ok"))
        self.assertEqual(self.vault_file.read_bytes()[:4], VAULT_MAGIC)
        # The snapshot is re-encrypted with the new password (a copy of the new vault).
        pw_bak = self.vault_file.with_name(self.vault_file.name + ".bak")
        self.assertTrue(pw_bak.exists())
        self.assertEqual(os.stat(pw_bak).st_mode & 0o777, 0o600)
        self.assertEqual(pw_bak.read_bytes(), self.vault_file.read_bytes())

    def test_22_cross_process_file_lock_serializes_vault_access(self):
        import fcntl
        import threading

        lock_path = self.vault_file.with_name(self.vault_file.name + ".lock")
        self.assertTrue(lock_path.exists(), "vault.lock should exist after vault operations")
        self.assertEqual(os.stat(lock_path).st_mode & 0o777, 0o600)

        # Read current vault data before holding the external lock.
        unlocked = self._post("/api/vault/unlock", {"password": "NewSecretPassword888!"})
        self.assertTrue(unlocked.get("ok"), unlocked)

        holder = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import fcntl, sys\n"
                "f = open(sys.argv[1], 'r+')\n"
                "fcntl.flock(f, fcntl.LOCK_EX)\n"
                "print('locked', flush=True)\n"
                "sys.stdin.read()\n",
                str(lock_path),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            self.assertEqual(holder.stdout.readline().strip(), "locked")
            res_box = {}

            def do_save():
                res_box["res"] = self._post(
                    "/api/vault/save",
                    {"password": "NewSecretPassword888!", "data": unlocked["data"]},
                )

            worker = threading.Thread(target=do_save)
            worker.start()
            time.sleep(0.6)
            self.assertTrue(
                worker.is_alive(),
                "save must block while another process holds the vault.lock flock",
            )
            holder.stdin.close()
            holder.wait(timeout=5)
            worker.join(timeout=10)
            self.assertFalse(worker.is_alive())
            self.assertTrue(res_box["res"].get("ok"), res_box)
        finally:
            if holder.poll() is None:
                holder.kill()
                holder.wait(timeout=3)
            if holder.stdin:
                holder.stdin.close()
            if holder.stdout:
                holder.stdout.close()
        # Ensure the lock is not left held after the external process exits.
        with open(lock_path, "r+") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fh, fcntl.LOCK_UN)

    def test_23_v3_format_upgrade_export_symlink_and_endpoint_removal(self):
        from src.server import (
            ARGON2_M_COST,
            ARGON2_P_COST,
            ARGON2_T_COST,
            VAULT_FORMAT_LATEST,
            VAULT_FORMAT_V2,
            _parse_vault_bytes,
            _vault_header,
            create_vault,
            derive_key_argon2,
            encrypt,
            export_vault,
            save_vault,
            unlock_vault,
        )

        # The live server vault was created in the latest format; /api/status reports it.
        self.assertEqual(self.vault_file.read_bytes()[4], VAULT_FORMAT_LATEST)
        with urllib.request.urlopen(f"{self.base_url}/api/status", timeout=5) as resp:
            status = json.loads(resp.read().decode("utf-8"))
        self.assertEqual(status.get("format"), VAULT_FORMAT_LATEST)

        with tempfile.TemporaryDirectory() as tmp:
            vault_file = Path(tmp) / "vault.enc"
            pw = "FormatUpgrade123!"
            salt = b"\x42" * 32
            key = derive_key_argon2(pw, salt)
            v2 = _vault_header(
                VAULT_FORMAT_V2, ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, salt
            ) + encrypt(json.dumps({"entries": []}), key)
            vault_file.write_bytes(v2)
            with unittest.mock.patch.dict(os.environ, {"NUTCRACKER_VAULT_FILE": str(vault_file)}):
                self.assertEqual(_parse_vault_bytes(v2)["version"], 2)
                # Unlocking reports the old format and flags the upgrade ...
                unlocked = unlock_vault(pw)
                self.assertTrue(unlocked.get("ok"), unlocked)
                self.assertEqual(unlocked.get("format"), 2)
                self.assertTrue(unlocked.get("needs_upgrade"))
                # ... and a plain save upgrades the file to v3 under the same key.
                saved = save_vault(pw, {"entries": [{"id": "1", "platform": "OpenAI", "value": "sk-v3"}]})
                self.assertTrue(saved.get("ok"), saved)
                upgraded = vault_file.read_bytes()
                self.assertEqual(upgraded[4], VAULT_FORMAT_LATEST)
                self.assertEqual(upgraded[20:52], salt)
                self.assertFalse(unlock_vault(pw).get("needs_upgrade"))
                # Weakening the header parameters is now rejected end to end.
                tampered = bytearray(upgraded)
                tampered[8:12] = (8 * 1024).to_bytes(4, "big")
                vault_file.write_bytes(bytes(tampered))
                self.assertEqual(unlock_vault(pw).get("code"), "AUTH_FAILED")
                self.assertEqual(save_vault(pw, {"entries": []}).get("code"), "AUTH_FAILED")

                # Export refuses a symbolic link planted at the target path.
                vault_file.write_bytes(upgraded)
                real = Path(tmp) / "real.json"
                real.write_text("keep me", encoding="utf-8")
                link = Path(tmp) / "link.json"
                link.symlink_to(real)
                res_link = export_vault(pw, str(link), encrypted=False, passphrase="")
                self.assertEqual(res_link.get("code"), "INVALID_ARGUMENT")
                self.assertIn("symbolic link", res_link.get("error", ""))
                self.assertEqual(real.read_text(encoding="utf-8"), "keep me")
                self.assertTrue(link.is_symlink())

            # A pre-existing user-chosen directory keeps its permissions while
            # the vault file itself stays owner-only; ten characters pass the policy.
            custom = Path(tmp) / "custom"
            custom.mkdir()
            custom.chmod(0o755)
            with unittest.mock.patch.dict(os.environ, {"NUTCRACKER_VAULT_FILE": str(custom / "vault.enc")}):
                created = create_vault("Abcdefgh12")
                self.assertTrue(created.get("ok"), created)
                self.assertEqual(os.stat(custom).st_mode & 0o777, 0o755)
                self.assertEqual(os.stat(custom / "vault.enc").st_mode & 0o777, 0o600)

        # The unauthenticated quit endpoint is gone.
        res_quit = self._post("/api/app/quit", {})
        self.assertEqual(res_quit.get("code"), "UNKNOWN_ENDPOINT")


if __name__ == '__main__':
    unittest.main()
