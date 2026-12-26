"""
Regression tests for terminal escape/control sanitization.

Untrusted filenames and paths are printed by the CLI.  ANSI/OSC sequences and
remaining control characters can spoof terminal output (title changes, colors,
cursor movement), and Unicode format characters can disguise text.
"""

import contextlib
import io
import logging
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forensic_harvester.utils import (
    ForensicFormatter,
    PlainFormatter,
    print_status,
    sanitize_terminal,
)


class TestSanitizeTerminal(unittest.TestCase):
    def test_strips_csi_sequences(self):
        self.assertEqual(sanitize_terminal("\x1b[31mred\x1b[0m"), "red")

    def test_strips_osc_title_sequence(self):
        self.assertEqual(sanitize_terminal("\x1b]0;pwned\x07name"), "name")

    def test_strips_dcs_sequence(self):
        self.assertEqual(sanitize_terminal("\x1bP1;2|q\x1b\\tail"), "tail")

    def test_strips_remaining_escapes(self):
        self.assertEqual(sanitize_terminal("a\x1bb"), "ab")

    def test_strips_control_characters(self):
        self.assertEqual(sanitize_terminal("a\x00b\x0bc\x7fd"), "abcd")

    def test_preserves_tabs_newlines_and_cr(self):
        self.assertEqual(sanitize_terminal("a\tb\nc\rd"), "a\tb\nc\rd")

    def test_strips_unicode_format_characters(self):
        # RIGHT-TO-LEFT OVERRIDE can disguise the visible filename.
        self.assertEqual(sanitize_terminal("evil\u202efilename"), "evilfilename")

    def test_preserves_normal_text(self):
        self.assertEqual(sanitize_terminal("normal file (1).jpg"), "normal file (1).jpg")


class TestPrintAndLogSanitization(unittest.TestCase):
    def test_print_status_sanitizes_value(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            print_status("File", "evil\x1b[2J\x07name")
        output = buf.getvalue()
        self.assertNotIn("\x1b", output)
        self.assertNotIn("\x07", output)
        self.assertIn("evilname", output)

    def test_forensic_formatter_sanitizes_message(self):
        record = logging.LogRecord(
            "forensic_harvester.test",
            logging.WARNING,
            __file__,
            1,
            "name=\x1b]0;pwned\x07.txt",
            None,
            None,
        )
        output = ForensicFormatter().format(record)
        self.assertNotIn("\x1b", output)
        self.assertNotIn("\x07", output)
        # The OSC title payload is part of the control sequence and is dropped.
        self.assertIn("name=.txt", output)
        self.assertNotIn("pwned", output)

    def test_plain_formatter_sanitizes_message(self):
        record = logging.LogRecord(
            "forensic_harvester.test",
            logging.WARNING,
            __file__,
            1,
            "name=\x1b[31mred\x1b[0m.txt",
            None,
            None,
        )
        output = PlainFormatter().format(record)
        self.assertNotIn("\x1b", output)
        self.assertIn("red", output)


if __name__ == "__main__":
    unittest.main(verbosity=2)