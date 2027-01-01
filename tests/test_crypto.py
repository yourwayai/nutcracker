#!/usr/bin/env python3
"""
Unit tests for Nutcracker's cryptographic functions (AES-256-GCM + PBKDF2).
"""

import json
import os
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.server import SALT_BYTES, decrypt, derive_key, encrypt


class TestCrypto(unittest.TestCase):
    def test_derive_key_deterministic(self):
        salt = b"A" * SALT_BYTES
        k1 = derive_key("master_password_456", salt)
        k2 = derive_key("master_password_456", salt)
        self.assertEqual(k1, k2)
        self.assertEqual(len(k1), 32)

        # Different salt gives different key
        salt_diff = b"B" * SALT_BYTES
        k_diff = derive_key("master_password_456", salt_diff)
        self.assertNotEqual(k1, k_diff)

    def test_encrypt_decrypt_roundtrip(self):
        salt = b"S" * SALT_BYTES
        key = derive_key("pass_secret_xyz", salt)
        sample = '{"entries": [{"id": "1", "title": "GitHub Token", "key": "ghp_xxxxxxxxxxxx", "category": "GitHub"}]}'

        encrypted = encrypt(sample, key)
        # 12 bytes nonce + ciphertext + 16 bytes auth tag
        self.assertGreater(len(encrypted), 12 + 16)

        decrypted = decrypt(encrypted, key)
        self.assertEqual(decrypted, sample)

    def test_decrypt_wrong_key_fails(self):
        salt = b"S" * SALT_BYTES
        k_right = derive_key("correct_pass", salt)
        k_wrong = derive_key("incorrect_pass", salt)

        blob = encrypt("sensitive payload", k_right)
        with self.assertRaises(Exception):
            decrypt(blob, k_wrong)

    def test_decrypt_tampered_ciphertext_fails(self):
        salt = b"S" * SALT_BYTES
        key = derive_key("my_pass", salt)
        blob = bytearray(encrypt("authenticated message", key))

        # Tamper with the last byte
        blob[-1] ^= 0xAA

        with self.assertRaises(Exception):
            decrypt(bytes(blob), key)

    def test_utf8_chinese_and_symbols(self):
        salt = b"U" * SALT_BYTES
        key = derive_key("主密码_🔑_测试", salt)
        text = "平台名称: 阿里云大模型 API 🚀 | 说明: 生产高危调用凭证"

        blob = encrypt(text, key)
        self.assertEqual(decrypt(blob, key), text)

    def test_decrypt_fuzz_malformed_blobs(self):
        rng = random.Random(20261125)
        salt = b"F" * SALT_BYTES
        key = derive_key("fuzz_master_password", salt)

        # Boundary lengths and random malformed payloads must raise clean exceptions
        for length in list(range(0, 65)) + [128, 256, 512]:
            for _ in range(5):
                blob = bytes(rng.getrandbits(8) for _ in range(length))
                with self.assertRaises(Exception):
                    decrypt(blob, key)

        # Truncate and mutate every offset of a valid encrypted payload
        valid_blob = encrypt('{"entries":[{"id":"1","key":"test-val"}]}', key)
        for cut in range(len(valid_blob)):
            with self.assertRaises(Exception):
                decrypt(valid_blob[:cut], key)
        for pos in range(len(valid_blob)):
            mutated = bytearray(valid_blob)
            mutated[pos] ^= 0x01
            with self.assertRaises(Exception):
                decrypt(bytes(mutated), key)

    def test_argon2id_fixed_vector(self):
        from src.server import derive_key_argon2

        salt = b"\x55" * SALT_BYTES
        key = derive_key_argon2("CrossPlatformPassword2026!", salt)
        # Shared with test_argon2id_fixed_vector in src-tauri/src/crypto.rs
        self.assertEqual(
            key.hex(),
            "284429ccb6fafccef2b6d42227dd3bfe67804ff9155d17005d3e3499d08e0131",
        )
        self.assertNotEqual(key, derive_key_argon2("another-password", salt))
        self.assertNotEqual(key, derive_key_argon2("CrossPlatformPassword2026!", b"\x66" * SALT_BYTES))

    def test_vault_format_detection(self):
        from src.server import (
            ARGON2_M_COST,
            ARGON2_P_COST,
            ARGON2_T_COST,
            VAULT_FORMAT_LATEST,
            VAULT_FORMAT_V2,
            VAULT_MAGIC,
            VaultFormatError,
            _decrypt_vault_blob,
            _encode_vault,
            _encrypt_vault_file,
            _new_argon2_vault_blob,
            _parse_vault_bytes,
            _vault_header,
            derive_key,
            derive_key_argon2,
            encrypt,
        )

        blob = _new_argon2_vault_blob("VaultFormatPass123!", '{"entries": []}')
        self.assertEqual(blob[:4], VAULT_MAGIC)
        parsed = _parse_vault_bytes(blob)
        self.assertEqual(parsed["version"], VAULT_FORMAT_LATEST)
        self.assertEqual(parsed["kdf"], "argon2id")
        self.assertEqual(parsed["m_cost"], 19456)
        self.assertEqual(parsed["t_cost"], 2)
        self.assertEqual(parsed["p_cost"], 1)
        self.assertEqual(parsed["aad"], blob[:52])
        self.assertEqual(_encode_vault(parsed, parsed["blob"]), blob)

        # v3 authenticates its header: weakening the Argon2id parameters, the
        # downgrade a v2 file silently accepted, now fails decryption.
        downgraded = bytearray(blob)
        downgraded[8:12] = (8 * 1024).to_bytes(4, "big")
        downgraded[12:16] = (1).to_bytes(4, "big")
        downgraded_parsed = _parse_vault_bytes(bytes(downgraded))
        downgraded_key = derive_key_argon2(
            "VaultFormatPass123!", downgraded_parsed["salt"],
            downgraded_parsed["m_cost"], downgraded_parsed["t_cost"],
            downgraded_parsed["p_cost"],
        )
        with self.assertRaises(Exception):
            _decrypt_vault_blob(downgraded_parsed, downgraded_key)

        # A genuine v2 file (unauthenticated header) still unlocks and is
        # upgraded to v3 by the next write, under the same key.
        v2_salt = b"\x21" * SALT_BYTES
        v2_key = derive_key_argon2("VaultFormatPass123!", v2_salt)
        v2 = _vault_header(
            VAULT_FORMAT_V2, ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, v2_salt
        ) + encrypt('{"entries": []}', v2_key)
        v2_parsed = _parse_vault_bytes(v2)
        self.assertEqual(v2_parsed["version"], 2)
        self.assertIsNone(v2_parsed["aad"])
        self.assertEqual(json.loads(_decrypt_vault_blob(v2_parsed, v2_key)), {"entries": []})
        self.assertEqual(_encode_vault(v2_parsed, v2_parsed["blob"]), v2)
        upgraded = _encrypt_vault_file(v2_parsed, v2_key, '{"entries": []}')
        self.assertEqual(upgraded[4], VAULT_FORMAT_LATEST)
        self.assertEqual(upgraded[20:52], v2_salt)
        self.assertEqual(json.loads(_decrypt_vault_blob(_parse_vault_bytes(upgraded), v2_key)), {"entries": []})

        # Legacy format: 32-byte salt + PBKDF2 blob
        salt = b"L" * SALT_BYTES
        key = derive_key("LegacyPass123!", salt)
        legacy = salt + encrypt('{"entries": []}', key)
        legacy_parsed = _parse_vault_bytes(legacy)
        self.assertEqual(legacy_parsed["version"], 1)
        self.assertEqual(legacy_parsed["kdf"], "pbkdf2-sha256")
        self.assertEqual(_encode_vault(legacy_parsed, legacy_parsed["blob"]), legacy)

        # Truncated or unsupported headers are rejected
        with self.assertRaises(VaultFormatError) as ctx:
            _parse_vault_bytes(blob[:60])
        self.assertEqual(ctx.exception.code, "VAULT_CORRUPTED")
        bad_version = bytearray(blob)
        bad_version[4] = 9
        with self.assertRaises(VaultFormatError):
            _parse_vault_bytes(bytes(bad_version))
        bad_params = bytearray(blob)
        bad_params[8:12] = (1).to_bytes(4, "big")  # m_cost too small
        with self.assertRaises(VaultFormatError):
            _parse_vault_bytes(bytes(bad_params))

        # Crafted headers requesting excessive memory/CPU must be rejected
        # before any key derivation is attempted.
        def with_params(m_cost, t_cost, p_cost):
            crafted = bytearray(blob)
            crafted[8:12] = m_cost.to_bytes(4, "big")
            crafted[12:16] = t_cost.to_bytes(4, "big")
            crafted[16:20] = p_cost.to_bytes(4, "big")
            return bytes(crafted)

        for m_cost, t_cost, p_cost in (
            (4 * 1024 * 1024, 2, 1),   # 4 GiB memory request
            (0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF),
            (19456, 100, 1),           # too many passes
            (19456, 2, 64),            # too many lanes
            (256 * 1024, 10, 1),       # exceeds combined work cap
        ):
            with self.assertRaises(VaultFormatError) as ctx:
                _parse_vault_bytes(with_params(m_cost, t_cost, p_cost))
            self.assertEqual(ctx.exception.code, "VAULT_CORRUPTED")
        # Upper boundary within the cap still parses.
        ok_parsed = _parse_vault_bytes(with_params(256 * 1024, 8, 4))
        self.assertEqual(ok_parsed["m_cost"], 256 * 1024)

    def test_large_vault_5000_entries_stress(self):
        num_entries = 5500
        entries = [
            {
                "id": f"stress_{i:04d}",
                "title": f"Synthetic Key #{i:04d}",
                "key": f"test-sk-synthetic-{i:04d}-0123456789abcdef",
                "category": "OpenAI" if i % 2 == 0 else "Anthropic",
                "notes": f"Stress entry {i}",
            }
            for i in range(num_entries)
        ]
        payload_str = json.dumps({"entries": entries})

        salt1 = b"1" * SALT_BYTES
        key1 = derive_key("StressPasswordOld!2026", salt1)
        start = time.monotonic()
        encrypted1 = encrypt(payload_str, key1)

        # Simulate master password rotation + atomic write to an isolated temp vault
        with tempfile.TemporaryDirectory(prefix="nutcracker_stress_") as tmpdir:
            vault_path = Path(tmpdir) / "vault.enc"
            tmp_path = Path(tmpdir) / "vault.enc.tmp"
            with open(tmp_path, "wb") as f:
                f.write(salt1 + encrypted1)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, vault_path)

            raw1 = vault_path.read_bytes()
            decrypted1 = decrypt(raw1[SALT_BYTES:], derive_key("StressPasswordOld!2026", raw1[:SALT_BYTES]))

            salt2 = b"2" * SALT_BYTES
            key2 = derive_key("StressPasswordNew!2026", salt2)
            encrypted2 = encrypt(decrypted1, key2)

            tmp_path2 = Path(tmpdir) / "vault.enc.tmp2"
            with open(tmp_path2, "wb") as f:
                f.write(salt2 + encrypted2)
            os.chmod(tmp_path2, 0o600)
            os.replace(tmp_path2, vault_path)
            elapsed = time.monotonic() - start

            # Verify atomic swap left no temp files and preserved 0600 permissions
            remaining = [p.name for p in Path(tmpdir).iterdir()]
            self.assertEqual(remaining, ["vault.enc"])
            self.assertEqual(os.stat(vault_path).st_mode & 0o777, 0o600)

            raw2 = vault_path.read_bytes()
            decrypted2 = decrypt(raw2[SALT_BYTES:], key2)
            parsed = json.loads(decrypted2)
            self.assertEqual(len(parsed["entries"]), num_entries)
            self.assertEqual(parsed["entries"][0]["id"], "stress_0000")
            self.assertEqual(parsed["entries"][-1]["id"], f"stress_{num_entries - 1:04d}")
            self.assertLess(elapsed, 15.0, f"Large vault rotation took too long: {elapsed:.2f}s")


if __name__ == '__main__':
    unittest.main()
