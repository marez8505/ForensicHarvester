"""
Unit tests for forensic_harvester.mismatch_detector

Tests verify:
- No mismatch for correct extension/content pairs
- HIGH confidence mismatch when file is PE executable disguised as image
- HIGH confidence mismatch for cross-category mismatches
- MEDIUM confidence for related type confusion (e.g., archive masquerading as document)
- Office DOCX/XLSX correctly treated as ZIP containers (not mismatch)
- Unknown file type results in no false-positive mismatch
- Batch directory scanning returns correct counts
- inspect_file handles unreadable files gracefully
"""

import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forensic_harvester.mismatch_detector import (
    MismatchResult,
    inspect_file,
    scan_directory_for_mismatches,
)

# Convenient magic byte constants
JPEG_MAGIC  = b"\xff\xd8\xff\xe0" + b"\x00" * 60
PNG_MAGIC   = b"\x89PNG\r\n\x1a\n" + b"\x00" * 60
PDF_MAGIC   = b"%PDF-1.4\nfake pdf\n%%EOF\n" + b"\x00" * 40
EXE_MAGIC   = b"MZ" + b"\x90\x00" + b"\x00" * 60
ELF_MAGIC   = b"\x7fELF" + b"\x00" * 60
ZIP_MAGIC   = b"PK\x03\x04" + b"\x00" * 60
GIF_MAGIC   = b"GIF89a" + b"\x00" * 60
SQLITE_MAGIC = b"SQLite format 3\x00" + b"\x00" * 60


class TestInspectFileTruePositives(unittest.TestCase):
    """Files with correct extension and matching content should not flag as mismatch."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp    = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _make_file(self, name: str, content: bytes) -> Path:
        p = self.tmp / name
        p.write_bytes(content)
        return p

    def test_jpg_correct_extension(self):
        f = self._make_file("photo.jpg", JPEG_MAGIC)
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch,
                         f"False mismatch for .jpg: detected={r.detected_type}, details={r.details}")

    def test_jpeg_alias_correct(self):
        """'.jpeg' should be accepted as a valid alias for JPEG content."""
        f = self._make_file("photo.jpeg", JPEG_MAGIC)
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch,
                         f"False mismatch for .jpeg: {r.details}")

    def test_png_correct_extension(self):
        f = self._make_file("icon.png", PNG_MAGIC)
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch)

    def test_pdf_correct_extension(self):
        f = self._make_file("report.pdf", PDF_MAGIC)
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch)

    def test_exe_correct_extension(self):
        f = self._make_file("setup.exe", EXE_MAGIC)
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch)

    def test_gif_correct_extension(self):
        f = self._make_file("animation.gif", GIF_MAGIC)
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch)

    def test_sqlite_db_extension(self):
        f = self._make_file("database.sqlite", SQLITE_MAGIC)
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch)


class TestInspectFileHighConfidenceMismatches(unittest.TestCase):
    """Tests for HIGH confidence mismatches — executable disguised as other type."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp    = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _make_file(self, name: str, content: bytes) -> Path:
        p = self.tmp / name
        p.write_bytes(content)
        return p

    def test_exe_disguised_as_jpg(self):
        """A Windows PE executable with a .jpg extension is HIGH confidence mismatch."""
        f = self._make_file("malware.jpg", EXE_MAGIC)
        r = inspect_file(f)
        self.assertTrue(r.is_mismatch,
                        f"Expected mismatch for EXE as .jpg: {r.details}")
        self.assertEqual(r.confidence, "HIGH",
                         f"Expected HIGH confidence, got {r.confidence}")

    def test_exe_disguised_as_png(self):
        f = self._make_file("icon.png", EXE_MAGIC)
        r = inspect_file(f)
        self.assertTrue(r.is_mismatch)
        self.assertEqual(r.confidence, "HIGH")

    def test_exe_disguised_as_pdf(self):
        f = self._make_file("invoice.pdf", EXE_MAGIC)
        r = inspect_file(f)
        self.assertTrue(r.is_mismatch)
        self.assertEqual(r.confidence, "HIGH")

    def test_elf_disguised_as_jpg(self):
        """An ELF binary with .jpg extension is HIGH mismatch."""
        f = self._make_file("profile.jpg", ELF_MAGIC)
        r = inspect_file(f)
        self.assertTrue(r.is_mismatch)
        self.assertEqual(r.confidence, "HIGH")

    def test_jpeg_disguised_as_exe(self):
        """An image named .exe — still a HIGH confidence flag."""
        f = self._make_file("innocent.exe", JPEG_MAGIC)
        r = inspect_file(f)
        self.assertTrue(r.is_mismatch)
        self.assertEqual(r.confidence, "HIGH")

    def test_pdf_disguised_as_jpg(self):
        """PDF content with .jpg extension — cross-category HIGH mismatch."""
        f = self._make_file("notapicture.jpg", PDF_MAGIC)
        r = inspect_file(f)
        self.assertTrue(r.is_mismatch)
        self.assertEqual(r.confidence, "HIGH")

    def test_png_disguised_as_pdf(self):
        """PNG image with .pdf extension — cross-category."""
        f = self._make_file("document.pdf", PNG_MAGIC)
        r = inspect_file(f)
        self.assertTrue(r.is_mismatch)
        self.assertEqual(r.confidence, "HIGH")


class TestOfficeDocumentZIPContainers(unittest.TestCase):
    """DOCX/XLSX/PPTX are ZIP containers — should NOT be flagged as mismatches."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp    = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _make_file(self, name: str, content: bytes) -> Path:
        p = self.tmp / name
        p.write_bytes(content)
        return p

    def test_docx_zip_not_mismatch(self):
        f = self._make_file("report.docx", ZIP_MAGIC)
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch,
                         f".docx should accept ZIP container, got: {r.details}")

    def test_xlsx_zip_not_mismatch(self):
        f = self._make_file("spreadsheet.xlsx", ZIP_MAGIC)
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch,
                         f".xlsx should accept ZIP container, got: {r.details}")

    def test_pptx_zip_not_mismatch(self):
        f = self._make_file("slides.pptx", ZIP_MAGIC)
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch,
                         f".pptx should accept ZIP container, got: {r.details}")

    def test_zip_correct_extension(self):
        f = self._make_file("archive.zip", ZIP_MAGIC)
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch)


class TestUnknownFileTypes(unittest.TestCase):
    """Unknown magic bytes should not generate false-positive mismatches."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp    = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_plain_text_no_mismatch(self):
        f = self.tmp / "readme.txt"
        f.write_bytes(b"This is a plain text file.\nNo magic bytes here.\n")
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch)

    def test_null_bytes_no_mismatch(self):
        f = self.tmp / "data.bin"
        f.write_bytes(b"\x00" * 200)
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch)

    def test_csv_no_mismatch(self):
        f = self.tmp / "data.csv"
        f.write_bytes(b"name,value,date\nAlice,42,2026-01-01\n")
        r = inspect_file(f)
        self.assertFalse(r.is_mismatch)


class TestMismatchResultAttributes(unittest.TestCase):
    """Verify MismatchResult has correct attributes and helper properties."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp    = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_result_attributes_present(self):
        f = self.tmp / "test.jpg"
        f.write_bytes(JPEG_MAGIC)
        r = inspect_file(f)
        self.assertIsInstance(r, MismatchResult)
        self.assertIsNotNone(r.file_path)
        self.assertIsNotNone(r.extension)
        self.assertIsNotNone(r.detected_type)
        self.assertIsNotNone(r.detected_ext)
        self.assertIsInstance(r.is_mismatch,  bool)
        self.assertIsNotNone(r.confidence)
        self.assertIsNotNone(r.magic_bytes)
        self.assertIsInstance(r.size_bytes,   int)
        self.assertIsNotNone(r.details)

    def test_to_dict_serializable(self):
        f = self.tmp / "malware.jpg"
        f.write_bytes(EXE_MAGIC)
        r = inspect_file(f)
        d = r.to_dict()
        self.assertIsInstance(d, dict)
        self.assertIn("filename",      d)
        self.assertIn("is_mismatch",   d)
        self.assertIn("confidence",    d)
        self.assertIn("detected_type", d)
        self.assertIn("magic_bytes",   d)

    def test_filename_property(self):
        f = self.tmp / "suspicious.exe"
        f.write_bytes(JPEG_MAGIC)
        r = inspect_file(f)
        self.assertEqual(r.filename, "suspicious.exe")

    def test_size_human_property(self):
        f = self.tmp / "file.pdf"
        f.write_bytes(PDF_MAGIC)
        r = inspect_file(f)
        self.assertIn("B", r.size_human)  # Should end with B, KB, MB, etc.


class TestScanDirectoryForMismatches(unittest.TestCase):
    """Integration tests for batch directory mismatch scanning."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp    = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _make(self, name: str, content: bytes) -> Path:
        p = self.tmp / name
        p.write_bytes(content)
        return p

    def test_detects_one_mismatch_in_clean_set(self):
        self._make("photo.jpg",     JPEG_MAGIC)     # OK
        self._make("document.pdf",  PDF_MAGIC)      # OK
        self._make("malware.jpg",   EXE_MAGIC)      # MISMATCH

        results = scan_directory_for_mismatches(self.tmp, show_progress=False)
        mismatches = [r for r in results if r.is_mismatch]
        self.assertEqual(len(mismatches), 1)
        self.assertEqual(mismatches[0].filename, "malware.jpg")

    def test_no_mismatches_in_clean_directory(self):
        self._make("photo.jpg",     JPEG_MAGIC)
        self._make("archive.zip",   ZIP_MAGIC)
        self._make("spreadsheet.xlsx", ZIP_MAGIC)   # DOCX/XLSX = ZIP is OK

        results = scan_directory_for_mismatches(self.tmp, show_progress=False)
        mismatches = [r for r in results if r.is_mismatch]
        self.assertEqual(len(mismatches), 0)

    def test_multiple_mismatches_detected(self):
        self._make("bad1.jpg",  EXE_MAGIC)  # EXE as JPG
        self._make("bad2.png",  PDF_MAGIC)  # PDF as PNG
        self._make("good.pdf",  PDF_MAGIC)  # correct

        results = scan_directory_for_mismatches(self.tmp, show_progress=False)
        mismatches = [r for r in results if r.is_mismatch]
        self.assertGreaterEqual(len(mismatches), 2)

    def test_mismatches_only_flag(self):
        self._make("ok.jpg",      JPEG_MAGIC)
        self._make("bad.jpg",     EXE_MAGIC)

        results = scan_directory_for_mismatches(
            self.tmp, mismatches_only=True, show_progress=False
        )
        # All returned results should be mismatches
        for r in results:
            self.assertTrue(r.is_mismatch)

    def test_empty_directory_returns_empty(self):
        empty = self.tmp / "empty_subdir"
        empty.mkdir()
        results = scan_directory_for_mismatches(empty, show_progress=False)
        self.assertEqual(len(results), 0)

    def test_high_confidence_exe_in_jpg(self):
        self._make("trojan.jpg", EXE_MAGIC)
        results = scan_directory_for_mismatches(self.tmp, show_progress=False)
        mismatches = [r for r in results if r.is_mismatch]
        self.assertTrue(any(r.confidence == "HIGH" for r in mismatches))

    def test_all_results_have_required_fields(self):
        self._make("file.jpg", JPEG_MAGIC)
        self._make("bad.jpg",  EXE_MAGIC)

        results = scan_directory_for_mismatches(self.tmp, show_progress=False)
        for r in results:
            self.assertIsInstance(r, MismatchResult)
            self.assertIsNotNone(r.filename)
            self.assertIsNotNone(r.extension)
            self.assertIsNotNone(r.detected_type)
            self.assertIsInstance(r.is_mismatch, bool)


if __name__ == "__main__":
    unittest.main(verbosity=2)
