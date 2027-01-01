#!/usr/bin/env python3
"""
Minimal Playwright end-to-end smoke tests for Nutcracker's web UI.

Runs against the Python HTTP backend (src/server.py) in headless Chromium and
covers the critical user journeys:

- create vault -> unlock -> wrong password rejection
- add / edit / copy / favorite / search / bulk select + delete
- export JSON and .ncexport, import .ncexport / JSON / .env (merge + replace)
- lock button and keyboard shortcuts (Ctrl/Cmd+Shift+L / +K)
- legacy PBKDF2 vault unlock -> "Upgrade to Argon2id" -> re-unlock

Usage:
    python3 tests/e2e_smoke.py            # requires: pip install playwright
    python3 -m playwright install chromium

This file is intentionally NOT named test_*.py so the fast Python/Rust unit
suite (tests/run_all.py) does not depend on a browser.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - environment guard
    sync_playwright = None


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_until(predicate, timeout=10.0, interval=0.1, message="condition"):
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            if predicate():
                return
        except Exception as e:  # noqa: BLE001 - poll helper
            last_error = e
        time.sleep(interval)
    raise AssertionError(f"Timed out waiting for {message} (last error: {last_error})")


class ServerFixture:
    """Starts an isolated Python backend subprocess for one test class."""

    def __init__(self):
        self.temp_dir = tempfile.mkdtemp(prefix="nutcracker_e2e_")
        self.vault_dir = Path(self.temp_dir) / ".nutcracker"
        self.vault_file = self.vault_dir / "vault.enc"
        self.port = find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.proc = None

    def start(self, prepare_vault=None):
        if prepare_vault is not None:
            self.vault_dir.mkdir(parents=True, exist_ok=True)
            self.vault_file.write_bytes(prepare_vault)
            os.chmod(self.vault_file, 0o600)
        env = os.environ.copy()
        env["NUTCRACKER_VAULT_DIR"] = str(self.vault_dir)
        env["NUTCRACKER_VAULT_FILE"] = str(self.vault_file)
        env["NUTCRACKER_PORT"] = str(self.port)
        env["PYTHONPATH"] = str(PROJECT_ROOT)
        env["NUTCRACKER_NO_BROWSER"] = "1"
        env["NUTCRACKER_HEADLESS"] = "1"
        self.proc = subprocess.Popen(
            [sys.executable, str(PROJECT_ROOT / "src" / "server.py")],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        ready = False
        for _ in range(50):
            try:
                req = urllib.request.Request(
                    f"{self.base_url}/api/vault/exists",
                    data=b"{}",
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=1) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:  # noqa: BLE001 - server still starting
                time.sleep(0.15)
        if not ready:
            self.stop()
            raise RuntimeError("Failed to start Nutcracker server for E2E tests")

    def stop(self):
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3)
            except Exception:  # noqa: BLE001
                self.proc.kill()
                self.proc.wait(timeout=3)
            if self.proc.stdout:
                self.proc.stdout.close()
            if self.proc.stderr:
                self.proc.stderr.close()
            self.proc = None
        shutil.rmtree(self.temp_dir, ignore_errors=True)


@unittest.skipIf(sync_playwright is None, "playwright is not installed")
class E2ESmoke(unittest.TestCase):
    PASSWORD = "E2eMasterPass123!"

    @classmethod
    def setUpClass(cls):
        cls.server = ServerFixture()
        cls.server.start()
        cls.pw = sync_playwright().start()
        cls.browser = cls.pw.chromium.launch(headless=True)
        cls.context = cls.browser.new_context(
            viewport={"width": 1280, "height": 900},
            permissions=["clipboard-read", "clipboard-write"],
        )
        cls.page_errors = []
        cls.page = cls.context.new_page()
        cls.page.set_default_timeout(10000)
        cls.page.on("pageerror", lambda err: cls.page_errors.append(str(err)))
        cls.page.goto(cls.server.base_url, wait_until="domcontentloaded")

    @classmethod
    def tearDownClass(cls):
        try:
            cls.context.close()
            cls.browser.close()
        finally:
            cls.pw.stop()
            cls.server.stop()

    # ── helpers ────────────────────────────────────────────────────────────────
    def _toast(self):
        return self.page.locator("#toast")

    def _wait_toast(self, text, timeout=10.0):
        wait_until(
            lambda: text in self._toast().inner_text(),
            timeout=timeout,
            message=f"toast containing {text!r}",
        )

    def _key_count(self):
        return self.page.locator(".key-card").count()

    def _wait_key_count(self, expected, timeout=10.0):
        wait_until(
            lambda: self._key_count() == expected,
            timeout=timeout,
            message=f"{expected} key cards",
        )

    def _card(self, text):
        return self.page.locator(".key-card", has_text=text)

    def _open_settings(self):
        self.page.click("#btn-settings")
        self.page.wait_for_selector("#modal-settings", state="visible")

    def _close_modal(self, modal_id):
        self.page.click(f"#{modal_id} .modal-header .close-btn")
        self.page.wait_for_selector(f"#{modal_id}", state="hidden")

    def _unlock(self, password):
        self.page.fill("#master-pw", password)
        self.page.click("#auth-submit")

    def _add_key(self, platform, label, value, notes=""):
        before = self._key_count()
        self.page.click("#btn-add")
        self.page.wait_for_selector("#modal-key", state="visible")
        self.page.fill("#key-platform", platform)
        self.page.fill("#key-label", label)
        self.page.fill("#key-value", value)
        if notes:
            self.page.fill("#key-notes", notes)
        self.page.click("#btn-save-key")
        self.page.wait_for_selector("#modal-key", state="hidden")
        self._wait_key_count(before + 1)

    # ── tests (ordered) ────────────────────────────────────────────────────────
    def test_01_create_vault(self):
        page = self.page
        wait_until(
            lambda: page.locator("#auth-title").inner_text() == "Create Vault",
            message="Create Vault screen",
        )
        self.assertTrue(page.locator("#confirm-pw-group").is_visible())
        page.fill("#master-pw", "short")
        page.fill("#confirm-pw", "short")
        page.click("#auth-submit")
        wait_until(
            lambda: "at least 10" in page.locator("#auth-error").inner_text(),
            message="short password validation error",
        )
        self.assertFalse(page.locator("#screen-app").is_visible())

        # Mismatched confirmation is rejected too.
        page.fill("#master-pw", self.PASSWORD)
        page.fill("#confirm-pw", "MismatchPass123!")
        page.click("#auth-submit")
        wait_until(
            lambda: "do not match" in page.locator("#auth-error").inner_text(),
            message="password mismatch error",
        )
        self.assertFalse(page.locator("#screen-app").is_visible())

        page.fill("#confirm-pw", self.PASSWORD)
        page.click("#auth-submit")
        page.wait_for_selector("#screen-app.active")
        self.assertEqual(page.locator("#key-count").inner_text(), "0 keys")
        self.assertTrue(page.locator("#empty-state").is_visible())

    def test_02_add_edit_copy_favorite_search(self):
        page = self.page
        self._add_key("OpenAI", "Prod Key", "sk-e2e-openai-123456", "primary")
        self._add_key("Anthropic", "Claude Key", "sk-ant-e2e-456")
        self._add_key("GitHub", "GH Token", "ghp_e2e_789")
        self._wait_key_count(3)
        self.assertEqual(page.locator("#key-count").inner_text(), "3 keys")
        self.assertEqual(self._toast().inner_text(), "Key added.")

        # Platform presets auto-fill the category.
        self.assertIn("AI", self._card("Prod Key").inner_text())
        self.assertIn("Dev", self._card("GH Token").inner_text())

        # Edit through View -> Edit.
        self._card("Prod Key").locator('[data-action="view"]').click()
        page.wait_for_selector("#modal-view", state="visible")
        page.click("#btn-edit-key")
        page.wait_for_selector("#modal-key", state="visible")
        page.fill("#key-label", "Prod Key Edited")
        page.click("#btn-save-key")
        page.wait_for_selector("#modal-key", state="hidden")
        wait_until(lambda: self._card("Prod Key Edited").count() == 1, message="edited label")
        self.assertEqual(self._toast().inner_text(), "Key updated.")

        # Copy to clipboard.
        self._card("GH Token").locator('[data-action="copy"]').click()
        self._wait_toast("copied")
        wait_until(
            lambda: page.evaluate("navigator.clipboard.readText()") == "ghp_e2e_789",
            message="clipboard contents",
        )
        wait_until(
            lambda: "Used" in self._card("GH Token").inner_text(),
            message="lastUsedAt update",
        )

        # Favorite.
        self._card("Claude Key").locator('[data-action="favorite"]').click()
        self._wait_toast("Added to favorites.")
        wait_until(
            lambda: "is-favorite" in (self._card("Claude Key").get_attribute("class") or ""),
            message="favorite class",
        )
        # Favorites view only shows the starred key.
        page.locator("#view-list li", has_text="Favorites").click()
        self._wait_key_count(1)
        page.locator("#view-list li", has_text="All Keys").click()
        self._wait_key_count(3)

        # Search filters by platform/label/notes.
        page.fill("#search-input", "claude")
        self._wait_key_count(1)
        self.assertEqual(page.locator("#key-count").inner_text(), "1 key")
        page.fill("#search-input", "primary")
        self._wait_key_count(1)
        self.assertIn("Prod Key Edited", self._card("Prod Key Edited").inner_text())
        page.fill("#search-input", "")
        self._wait_key_count(3)

    def test_03_bulk_select_and_delete(self):
        page = self.page
        page.click("#btn-select-mode")
        page.wait_for_selector(".card-select")
        self._card("GH Token").locator(".card-select").check()
        self.assertTrue(page.locator("#bulk-bar").is_visible())
        self.assertIn("1 selected", page.locator("#bulk-count").inner_text())
        page.click("#btn-bulk-delete")
        page.wait_for_selector("#modal-confirm", state="visible")
        page.click("#btn-confirm-delete")
        page.wait_for_selector("#modal-confirm", state="hidden")
        self._wait_key_count(2)
        self._wait_toast("Key deleted.")
        # Deleting leaves selection mode and hides the bulk bar.
        wait_until(
            lambda: page.locator("#btn-select-mode").inner_text() == "Select"
            and not page.locator("#bulk-bar").is_visible(),
            message="bulk bar hidden after delete",
        )

    def test_04_export_and_import_roundtrip(self):
        page = self.page
        tmp = Path(self.server.temp_dir)
        json_export = tmp / "e2e-export.json"
        enc_export = tmp / "e2e-export.ncexport"

        # Plain JSON export.
        self._open_settings()
        page.click("#btn-export")
        page.wait_for_selector("#modal-export", state="visible")
        page.select_option("#export-format", "plain")
        page.fill("#export-path", str(json_export))
        page.click("#btn-confirm-export")
        wait_until(lambda: json_export.exists(), message="JSON export file")
        exported = json.loads(json_export.read_text(encoding="utf-8"))
        self.assertEqual(len(exported["entries"]), 2)

        # Encrypted .ncexport export with an independent passphrase.
        page.click("#btn-export")
        page.wait_for_selector("#modal-export", state="visible")
        page.select_option("#export-format", "encrypted")
        page.fill("#export-path", str(enc_export))
        page.fill("#export-passphrase", "ExportPass123!")
        page.click("#btn-confirm-export")
        wait_until(lambda: enc_export.exists(), message=".ncexport export file")
        envelope = json.loads(enc_export.read_text(encoding="utf-8"))
        self.assertEqual(envelope["format"], "nutcracker-encrypted-export")
        self.assertNotIn("sk-e2e-openai", enc_export.read_text(encoding="utf-8"))

        # ── .env import (merge) with edge cases ──
        env_file = tmp / "e2e.env"
        env_file.write_text(
            "# comment line\n"
            'OPENAI_EXTRA="sk-extra#with-hash" # inline comment\n'
            "ANTHROPIC_EXTRA=sk-ant==\n"
            'MULTI_LINE="line1\nline2"\n'
            "NOT_A_PAIR\n",
            encoding="utf-8",
        )
        # Settings modal is still open from the export step.
        page.click("#btn-import")
        page.wait_for_selector("#modal-import", state="visible")
        page.set_input_files("#import-file", str(env_file))
        wait_until(
            lambda: ".env file" in page.locator("#import-desc").inner_text(),
            message=".env format hint",
        )
        page.click("#btn-confirm-import")
        self._wait_toast("Imported 3 keys (1 skipped).")
        page.wait_for_selector("#modal-import", state="hidden")
        self._wait_key_count(5)
        self.assertIn("OpenAI", self._card("OPENAI_EXTRA").inner_text())

        # ── .ncexport import: wrong passphrase is rejected ──
        page.click("#btn-import")
        page.wait_for_selector("#modal-import", state="visible")
        page.set_input_files("#import-file", str(enc_export))
        page.wait_for_selector("#import-passphrase-group", state="visible")
        page.fill("#import-passphrase", "WrongExportPass1!")
        page.click("#btn-confirm-import")
        wait_until(
            lambda: "passphrase" in page.locator("#import-error").inner_text().lower()
            or "wrong" in page.locator("#import-error").inner_text().lower(),
            message="wrong passphrase error",
        )
        self.assertTrue(page.locator("#modal-import").is_visible())

        # Correct passphrase, merge mode: everything is a duplicate.
        page.fill("#import-passphrase", "ExportPass123!")
        page.click("#btn-confirm-import")
        self._wait_toast("Imported 0 keys (2 skipped).")
        page.wait_for_selector("#modal-import", state="hidden")
        self._wait_key_count(5)

        # Replace mode requires explicit confirmation and keeps a .bak snapshot.
        page.click("#btn-import")
        page.wait_for_selector("#modal-import", state="visible")
        page.set_input_files("#import-file", str(json_export))
        wait_until(
            lambda: "Nutcracker JSON" in page.locator("#import-desc").inner_text(),
            message="JSON format hint",
        )
        page.select_option("#import-mode", "replace")
        page.wait_for_selector("#import-replace-confirm-wrap", state="visible")
        self.assertTrue(page.locator("#btn-confirm-import").is_disabled())
        page.check("#import-replace-confirm")
        self.assertFalse(page.locator("#btn-confirm-import").is_disabled())
        page.click("#btn-confirm-import")
        self._wait_toast("Imported 2 keys")
        page.wait_for_selector("#modal-import", state="hidden")
        self._wait_key_count(2)
        bak = Path(str(self.server.vault_file) + ".bak")
        self.assertTrue(bak.exists(), "replace import should snapshot the vault")
        self.assertEqual(os.stat(bak).st_mode & 0o777, 0o600)

        # Cancel out of the settings modal.
        self._close_modal("modal-settings")

    def test_05_lock_and_shortcuts(self):
        page = self.page
        # Ctrl+Shift+L locks the vault.
        page.keyboard.press("Control+Shift+L")
        page.wait_for_selector("#screen-auth.active")
        self.assertFalse(page.locator("#screen-app").is_visible())

        # Wrong password is rejected and keeps the app locked.
        self._unlock("DefinitelyWrongPass1!")
        wait_until(
            lambda: page.locator("#auth-error").inner_text() != "",
            message="wrong password error",
        )
        self.assertTrue(page.locator("#screen-auth.active").is_visible())

        self._unlock(self.PASSWORD)
        page.wait_for_selector("#screen-app.active")
        self._wait_key_count(2)

        # Ctrl+Shift+K focuses the search box.
        page.keyboard.press("Control+Shift+K")
        wait_until(
            lambda: page.evaluate("document.activeElement && document.activeElement.id") == "search-input",
            message="search focus shortcut",
        )
        page.fill("#search-input", "")

        # Lock button also locks.
        page.click("#btn-lock")
        page.wait_for_selector("#screen-auth.active")
        self._unlock(self.PASSWORD)
        page.wait_for_selector("#screen-app.active")
        self._wait_key_count(2)

    def test_06_idle_auto_lock(self):
        page = self.page
        page.clock.install()
        page.evaluate(
            """() => {
                const sel = document.getElementById('idle-timeout');
                sel.value = '60000';
                sel.dispatchEvent(new Event('change'));
            }"""
        )
        self._wait_toast("Auto-lock timeout updated.")
        page.clock.fast_forward(61_000)
        page.wait_for_selector("#screen-auth.active", timeout=5000)
        page.evaluate(
            """() => {
                localStorage.setItem('nutcracker.idleTimeoutMs', '300000');
                document.getElementById('idle-timeout').value = '300000';
            }"""
        )
        # Unlock again for any following test.
        self._unlock(self.PASSWORD)
        page.wait_for_selector("#screen-app.active")
        self._wait_key_count(2)

    def test_99_no_page_errors(self):
        self.assertEqual(self.page_errors, [], f"Uncaught JS errors: {self.page_errors}")


@unittest.skipIf(sync_playwright is None, "playwright is not installed")
class E2ELegacyUpgrade(unittest.TestCase):
    PASSWORD = "LegacyE2ePass123!"

    @classmethod
    def setUpClass(cls):
        from src.server import SALT_BYTES, derive_key, encrypt

        salt = b"E" * SALT_BYTES
        key = derive_key(cls.PASSWORD, salt)
        payload = json.dumps({"entries": [{
            "id": "legacy-e2e",
            "platform": "OpenAI",
            "label": "Legacy Key",
            "value": "sk-legacy-e2e",
            "category": "AI",
            "notes": "",
            "createdAt": "2026-01-01T00:00:00.000Z",
        }]})
        cls.legacy_bytes = salt + encrypt(payload, key)
        cls.server = ServerFixture()
        cls.server.start(prepare_vault=cls.legacy_bytes)
        cls.pw = sync_playwright().start()
        cls.browser = cls.pw.chromium.launch(headless=True)
        cls.page_errors = []
        cls.context = cls.browser.new_context(viewport={"width": 1280, "height": 900})
        cls.page = cls.context.new_page()
        cls.page.set_default_timeout(10000)
        cls.page.on("pageerror", lambda err: cls.page_errors.append(str(err)))
        cls.page.goto(cls.server.base_url, wait_until="domcontentloaded")

    @classmethod
    def tearDownClass(cls):
        try:
            cls.context.close()
            cls.browser.close()
        finally:
            cls.pw.stop()
            cls.server.stop()

    def test_legacy_unlock_and_one_click_upgrade(self):
        page = self.page
        wait_until(
            lambda: page.locator("#auth-title").inner_text() == "Unlock Vault",
            message="Unlock Vault screen",
        )
        page.fill("#master-pw", self.PASSWORD)
        page.click("#auth-submit")
        page.wait_for_selector("#screen-app.active")
        wait_until(lambda: page.locator(".key-card").count() == 1, message="legacy key card")
        self.assertIn("Legacy Key", page.locator(".key-card").inner_text())

        # Settings reports the legacy KDF and offers the upgrade button.
        page.click("#btn-settings")
        page.wait_for_selector("#modal-settings", state="visible")
        wait_until(
            lambda: "PBKDF2" in page.locator("#vault-kdf-display").inner_text(),
            message="legacy KDF label",
        )
        self.assertTrue(page.locator("#btn-migrate-kdf").is_visible())

        page.click("#btn-migrate-kdf")
        wait_until(
            lambda: "Vault upgraded to Argon2id." in page.locator("#toast").inner_text(),
            message="upgrade toast",
        )
        wait_until(
            lambda: "Argon2id" in page.locator("#vault-kdf-display").inner_text()
            and not page.locator("#btn-migrate-kdf").is_visible(),
            message="Argon2id KDF label",
        )
        # On-disk vault is now v2 Argon2id; the .bak snapshot was re-keyed as
        # well, so no legacy-KDF copy of the data is left behind.
        self.assertEqual(self.server.vault_file.read_bytes()[:4], b"NCKV")
        bak = Path(str(self.server.vault_file) + ".bak")
        self.assertTrue(bak.exists())
        self.assertEqual(bak.read_bytes()[:4], b"NCKV")
        self.assertEqual(bak.read_bytes(), self.server.vault_file.read_bytes())
        self.assertNotEqual(bak.read_bytes(), self.legacy_bytes)

        # Re-unlock still works after the upgrade.
        page.click("#modal-settings .modal-header .close-btn")
        page.wait_for_selector("#modal-settings", state="hidden")
        page.click("#btn-lock")
        page.wait_for_selector("#screen-auth.active")
        page.fill("#master-pw", self.PASSWORD)
        page.click("#auth-submit")
        page.wait_for_selector("#screen-app.active")
        wait_until(lambda: page.locator(".key-card").count() == 1, message="key after upgrade")

    def test_99_no_page_errors(self):
        self.assertEqual(self.page_errors, [], f"Uncaught JS errors: {self.page_errors}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
