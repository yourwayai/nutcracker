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

        # HTML responses carry a CSP header and nosniff.
        with urllib.request.urlopen(f"{self.base_url}/", timeout=5) as resp:
            csp = resp.headers.get("Content-Security-Policy") or ""
            self.assertIn("default-src 'self'", csp)
            self.assertIn("script-src 'self'", csp)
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


if __name__ == '__main__':
    unittest.main()
