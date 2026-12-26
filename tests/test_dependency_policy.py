"""
Regression test for the Jinja2 dependency floor.

Jinja2 3.1.6 is the first release addressing the sandbox-breakout advisory
GHSA-cpwx-vrp4-4pq7.  Both install paths must require it.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TestDependencyPolicy(unittest.TestCase):
    def test_requirements_require_jinja2_3_1_6_or_newer(self):
        text = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("Jinja2>=3.1.6", text)

    def test_setup_requires_jinja2_3_1_6_or_newer(self):
        text = (ROOT / "setup.py").read_text(encoding="utf-8")
        self.assertIn('"Jinja2>=3.1.6"', text)


if __name__ == "__main__":
    unittest.main(verbosity=2)