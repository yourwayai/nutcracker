#!/usr/bin/env python3
"""
Unit tests for import parsing helpers (src/server.py).

The `.env` edge cases are mirrored by
`test_parse_env_quotes_comments_equals_and_multiline` in src-tauri/src/import.rs.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.server import parse_env_entries  # noqa: E402


class TestEnvImportParsing(unittest.TestCase):
    def _by_label(self, entries):
        return {e["label"]: e for e in entries}

    def test_parse_env_edge_cases(self):
        text = (
            'FOO="a#b"\n'
            'BAR="a#b" # trailing comment\n'
            "TOKEN=abc==\n"
            "HASH=abc#def\n"
            "UNQUOTED=value # comment\n"
            "SINGLE='x # y'\n"
            'OPENAI_MULTI="line1\nline2"\n'
            'ESC="line\\nnext \\"quoted\\""\n'
            'BROKEN="unterminated\n'
            "OPENAI_AFTER=still-parsed\n"
        )
        entries, skipped = parse_env_entries(text)
        by_label = self._by_label(entries)
        self.assertEqual(by_label["FOO"]["value"], "a#b")
        self.assertEqual(by_label["BAR"]["value"], "a#b")
        self.assertEqual(by_label["TOKEN"]["value"], "abc==")
        self.assertEqual(by_label["HASH"]["value"], "abc#def")
        self.assertEqual(by_label["UNQUOTED"]["value"], "value")
        self.assertEqual(by_label["SINGLE"]["value"], "x # y")
        self.assertEqual(by_label["OPENAI_MULTI"]["value"], "line1\nline2")
        self.assertEqual(by_label["OPENAI_MULTI"]["platform"], "OpenAI")
        self.assertEqual(by_label["ESC"]["value"], 'line\nnext "quoted"')
        self.assertEqual(by_label["OPENAI_AFTER"]["value"], "still-parsed")
        self.assertEqual(skipped, 1)
        self.assertEqual(len(entries), 9)

    def test_parse_env_export_prefix_and_blank_values(self):
        text = "export OPENAI_API_KEY=sk-1\nEMPTY=\nEMPTY_QUOTED=''\n  # comment\nNOT_A_PAIR\n"
        entries, skipped = parse_env_entries(text)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["label"], "OPENAI_API_KEY")
        self.assertEqual(entries[0]["platform"], "OpenAI")
        self.assertEqual(entries[0]["category"], "AI")
        self.assertEqual(skipped, 3)

    def test_parse_env_quoted_multiline_with_comment_after_quote(self):
        text = 'AWS_SECRET="part1\npart2" # note\nAWS_KEY=k1\n'
        entries, skipped = parse_env_entries(text)
        by_label = self._by_label(entries)
        self.assertEqual(skipped, 0)
        self.assertEqual(by_label["AWS_SECRET"]["value"], "part1\npart2")
        self.assertEqual(by_label["AWS_KEY"]["value"], "k1")


if __name__ == "__main__":
    unittest.main()
