#!/usr/bin/env python3
"""Unit tests for the renderer password strength estimator and generator."""

import json
import shutil
import subprocess
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TOOLS_JS = PROJECT_ROOT / "src" / "renderer" / "password-tools.js"
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "node is not available")
class TestPasswordTools(unittest.TestCase):
    def _run(self, expression):
        script = (
            f"const tools = require({json.dumps(str(TOOLS_JS))});\n"
            f"const out = ({expression});\n"
            "process.stdout.write(JSON.stringify(out));"
        )
        proc = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=20)
        if proc.returncode != 0:
            self.fail(f"node failed: {proc.stderr.strip()}")
        return json.loads(proc.stdout)

    def test_strength_scores_common_weak_passwords(self):
        weak = self._run("tools.estimatePasswordStrength('password')")
        self.assertEqual(weak["score"], 0)
        self.assertEqual(weak["label"], "Very weak")
        self.assertIn("Avoid common words or phrases", weak["feedback"])

        sequence = self._run("tools.estimatePasswordStrength('abcdefgh')")
        self.assertLessEqual(sequence["score"], 1)

        empty = self._run("tools.estimatePasswordStrength('')")
        self.assertEqual(empty["score"], 0)
        self.assertEqual(empty["feedback"], [])

    def test_strength_scores_strong_and_generated_passwords(self):
        strong = self._run("tools.estimatePasswordStrength('Xy9!kLm2#Qw7')")
        self.assertGreaterEqual(strong["score"], 3)
        self.assertGreater(strong["entropyBits"], 60)

        result = self._run(
            "(function () { const pw = tools.generatePassword(20); "
            "return { pw, len: pw.length, strength: tools.estimatePasswordStrength(pw) }; })()"
        )
        self.assertEqual(result["len"], 20)
        self.assertEqual(result["strength"]["score"], 4)
        self.assertEqual(result["strength"]["label"], "Very strong")
        self.assertEqual(result["strength"]["feedback"], [])

    def test_generator_character_classes_and_uniqueness(self):
        result = self._run(
            "(function () { const a = tools.generatePassword(24); const b = tools.generatePassword(24); "
            "const tiny = tools.generatePassword(4); "
            "return { a, b, tinyLen: tiny.length, hasLower: /[a-z]/.test(a), hasUpper: /[A-Z]/.test(a), "
            "hasDigit: /[0-9]/.test(a), hasSymbol: /[^A-Za-z0-9]/.test(a) }; })()"
        )
        self.assertEqual(len(result["a"]), 24)
        self.assertNotEqual(result["a"], result["b"])
        self.assertEqual(result["tinyLen"], 8)
        self.assertTrue(result["hasLower"])
        self.assertTrue(result["hasUpper"])
        self.assertTrue(result["hasDigit"])
        self.assertTrue(result["hasSymbol"])
        # Ambiguous glyphs are excluded from the generated alphabet.
        for ambiguous in ("0", "O", "l"):
            self.assertNotIn(ambiguous, result["a"])


if __name__ == "__main__":
    unittest.main()
