"""
Regression tests for untrusted-data escaping in forensic HTML reports.

The report generator embeds filenames, paths, EXIF metadata, and mismatch
details into HTML.  Those values come from files on the scanned evidence
medium and must be neutralized before they reach the browser.
"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forensic_harvester.report_generator import (
    ScanResults,
    _render_html_fallback,
    generate_html_report,
)


FILENAME_PAYLOAD = '"><script>alert("filename")</script>.txt'
EXIF_MAKE_PAYLOAD = "<img src=x onerror=alert('exif-make')>"
EXIF_SOFTWARE_PAYLOAD = "<svg onload=alert('exif-software')>"
MISMATCH_FILENAME_PAYLOAD = "<img src=x onerror=alert('mismatch')>.jpg"
MISMATCH_DETAILS_PAYLOAD = "<script>alert('details')</script>"


def _build_results():
    results = ScanResults(
        target="/tmp/evidence",
        investigator="Investigator",
        case_number="CASE-2026-001",
    )
    results.files.append({
        "path": FILENAME_PAYLOAD,
        "filename": FILENAME_PAYLOAD,
        "absolute_path": "/tmp/evidence/" + FILENAME_PAYLOAD,
        "size_bytes": 10,
        "size_human": "10 B",
        "modified": "2026-01-01T00:00:00",
        "md5": "0" * 32,
        "sha256": "0" * 64,
        "exif": {
            "available": True,
            "has_gps": True,
            "gps": {"coordinates": "12.000000, 34.000000"},
            "camera_make": EXIF_MAKE_PAYLOAD,
            "camera_model": "",
            "software": EXIF_SOFTWARE_PAYLOAD,
            "datetime_orig": "2026:01:01 00:00:00",
        },
    })
    results.files.append({
        "path": "<svg onload=alert('exif-software')>.png",
        "filename": "<svg onload=alert('exif-software')>.png",
        "absolute_path": "/tmp/evidence/<svg onload=alert('exif-software')>.png",
        "size_bytes": 2,
        "size_human": "2 B",
        "modified": "2026-01-01T00:00:00",
        "md5": "1" * 32,
        "sha256": "1" * 64,
        "exif": {"available": False},
    })
    results.mismatches.append({
        "filename": MISMATCH_FILENAME_PAYLOAD,
        "path": "/tmp/evidence/" + MISMATCH_FILENAME_PAYLOAD,
        "extension": "jpg",
        "detected_type": "JPEG Image",
        "detected_ext": "jpg",
        "is_mismatch": True,
        "confidence": "HIGH",
        "magic_bytes": "ffd8ffe0",
        "size_bytes": 100,
        "size_human": "100 B",
        "details": MISMATCH_DETAILS_PAYLOAD,
    })
    return results


class TestGeneratedReportEscaping(unittest.TestCase):
    def test_generated_html_neutralizes_untrusted_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            generate_html_report(_build_results(), out_dir)
            html = (out_dir / "forensic_report.html").read_text(encoding="utf-8")

        # No executable markup from any untrusted source may survive.
        self.assertNotIn("<script>alert(\"filename\")</script>", html)
        self.assertNotIn("<img src=x onerror=alert('exif-make')>", html)
        self.assertNotIn("<svg onload=alert('exif-software')>", html)
        self.assertNotIn("<img src=x onerror=alert('mismatch')>", html)
        self.assertNotIn("<script>alert('details')</script>", html)
        self.assertNotIn('"><script>', html)

        # The escaped forms must be present so the report remains readable.
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("&lt;img", html)
        self.assertIn("&lt;svg", html)

    def test_generated_html_escapes_report_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            generate_html_report(_build_results(), out_dir)
            html = (out_dir / "forensic_report.html").read_text(encoding="utf-8")

        hostile = ScanResults(
            target="<img src=x onerror=alert('target')>",
            investigator="<script>alert('investigator')</script>",
            case_number="<svg onload=alert('case')>",
        )
        hostile.files.append({
            "path": "ok.txt",
            "filename": "ok.txt",
            "absolute_path": "/tmp/evidence/ok.txt",
            "size_bytes": 1,
            "size_human": "1 B",
            "modified": "2026-01-01T00:00:00",
            "md5": "0" * 32,
            "sha256": "0" * 64,
            "exif": {"available": False},
        })
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            generate_html_report(hostile, out_dir)
            html = (out_dir / "forensic_report.html").read_text(encoding="utf-8")

        self.assertNotIn("<img src=x onerror=alert('target')>", html)
        self.assertNotIn("<script>alert('investigator')</script>", html)
        self.assertNotIn("<svg onload=alert('case')>", html)
        self.assertIn("&lt;img", html)
        self.assertIn("&lt;script&gt;", html)


class TestFallbackWiring(unittest.TestCase):
    def test_fallback_wiring_escapes_untrusted_values(self):
        import forensic_harvester.report_generator as report_generator

        original = report_generator._JINJA2_AVAILABLE
        report_generator._JINJA2_AVAILABLE = False
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp)
                generate_html_report(_build_results(), out_dir)
                html = (out_dir / "forensic_report.html").read_text(encoding="utf-8")
        finally:
            report_generator._JINJA2_AVAILABLE = original

        self.assertNotIn("<script>alert(\"filename\")</script>", html)
        self.assertNotIn("<img src=x onerror=alert('exif-make')>", html)
        self.assertNotIn("<svg onload=alert('exif-software')>", html)
        self.assertNotIn("<img src=x onerror=alert('mismatch')>", html)
        self.assertNotIn("<script>alert('details')</script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("&lt;img", html)
        self.assertIn("&lt;svg", html)


class TestFallbackEscaping(unittest.TestCase):
    def _context(self):
        return {
            "report": {
                "generated": "<script>alert('generated')</script>",
                "target": "<img src=x onerror=alert('target')>",
                "investigator": "<script>alert('investigator')</script>",
                "case_number": "<svg onload=alert('case')>",
                "version": "1.0.0",
                "total_files": 1,
                "total_size_human": "10 B",
                "hashed_count": 1,
                "mismatch_count": 1,
                "high_risk_count": 1,
                "exif_count": 1,
                "gps_count": 1,
                "carved_count": 0,
            },
            "mismatches": [{
                "filename": MISMATCH_FILENAME_PAYLOAD,
                "extension": "jpg",
                "detected_type": "JPEG Image",
                "confidence": "HIGH",
                "magic_bytes": "ffd8ffe0",
                "details": MISMATCH_DETAILS_PAYLOAD,
            }],
            "files": [
                (0, {
                    "path": FILENAME_PAYLOAD,
                    "size_human": "10 B",
                    "modified": "2026-01-01T00:00:00",
                    "sha256": "0" * 64,
                }),
                (1, {
                    "path": "<svg onload=alert('fallback-svg')>.png",
                    "size_human": "2 B",
                    "modified": "2026-01-01T00:00:00",
                    "sha256": "1" * 64,
                }),
            ],
            "gps_files": [{
                "filename": FILENAME_PAYLOAD,
                "coordinates": "12.0, 34.0",
                "camera": EXIF_MAKE_PAYLOAD,
                "datetime_orig": "2026:01:01 00:00:00",
                "software": EXIF_SOFTWARE_PAYLOAD,
            }],
        }

    def test_fallback_html_neutralizes_untrusted_values(self):
        html = _render_html_fallback(self._context())

        self.assertNotIn("<script>alert('generated')</script>", html)
        self.assertNotIn("<img src=x onerror=alert('target')>", html)
        self.assertNotIn("<script>alert('investigator')</script>", html)
        self.assertNotIn("<svg onload=alert('case')>", html)
        self.assertNotIn("<img src=x onerror=alert('mismatch')>", html)
        self.assertNotIn("<script>alert('details')</script>", html)
        self.assertNotIn("<svg onload=alert('exif-software')>", html)
        self.assertNotIn("<script>alert('filename')</script>", html)

        self.assertIn("&lt;script&gt;", html)
        self.assertIn("&lt;img", html)
        self.assertIn("&lt;svg", html)


if __name__ == "__main__":
    unittest.main(verbosity=2)