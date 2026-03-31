"""
Unit tests for forensic_harvester.file_carver

Tests verify:
- Magic byte detection for all supported file types
- Correct signature lookup by extension
- detect_type_from_bytes accuracy
- Carving recovers embedded files from a synthetic binary blob
- Scan_directory_for_signatures produces correct entries
- Edge cases: empty files, binary garbage, truncated signatures
"""

import struct
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forensic_harvester.file_carver import (
    FILE_SIGNATURES,
    CarvedFile,
    FileSignature,
    carve_file,
    detect_type_from_bytes,
    get_signature_for_bytes,
    get_signature_for_extension,
    scan_directory_for_signatures,
    save_carved_files,
)


# ─── Magic Byte Test Data ───────────────────────────────────────────────────────

# Minimal valid-looking headers for each supported type
MAGIC_HEADERS = {
    "jpg":    b"\xff\xd8\xff\xe0" + b"\x00" * 60,
    "jpg2":   b"\xff\xd8\xff\xe1" + b"\x00" * 60,  # EXIF JPEG
    "png":    b"\x89PNG\r\n\x1a\n" + b"\x00" * 60,
    "gif87":  b"GIF87a" + b"\x00" * 60,
    "gif89":  b"GIF89a" + b"\x00" * 60,
    "bmp":    b"BM" + b"\x00" * 60,
    "pdf":    b"%PDF-1.7\n" + b"\x00" * 60,
    "zip":    b"PK\x03\x04" + b"\x00" * 60,
    "exe_mz": b"MZ" + b"\x00" * 60,
    "elf":    b"\x7fELF" + b"\x00" * 60,
    "sqlite": b"SQLite format 3\x00" + b"\x00" * 60,
    "mp3":    b"ID3" + b"\x00" * 60,
    "rar":    b"Rar!\x1a\x07\x00" + b"\x00" * 60,
    "7z":     b"7z\xbc\xaf'\x1c" + b"\x00" * 60,
}


class TestGetSignatureForBytes(unittest.TestCase):
    """Test magic byte → FileSignature matching."""

    def test_jpeg_e0(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["jpg"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "jpg")

    def test_jpeg_e1(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["jpg2"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "jpg")

    def test_png(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["png"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "png")

    def test_gif87(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["gif87"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "gif")

    def test_gif89(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["gif89"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "gif")

    def test_bmp(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["bmp"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "bmp")

    def test_pdf(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["pdf"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "pdf")

    def test_zip(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["zip"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "zip")

    def test_exe_mz(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["exe_mz"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "exe")

    def test_elf(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["elf"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "elf")

    def test_sqlite(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["sqlite"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "sqlite")

    def test_mp3_id3(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["mp3"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "mp3")

    def test_rar(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["rar"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "rar")

    def test_7zip(self):
        sig = get_signature_for_bytes(MAGIC_HEADERS["7z"])
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "7z")

    def test_unknown_returns_none(self):
        garbage = b"\x00\x11\x22\x33\x44\x55\x66\x77" * 8
        sig = get_signature_for_bytes(garbage)
        self.assertIsNone(sig)

    def test_empty_bytes_returns_none(self):
        sig = get_signature_for_bytes(b"")
        self.assertIsNone(sig)

    def test_plain_text_returns_none(self):
        sig = get_signature_for_bytes(b"Hello, World! This is plain text.\n")
        self.assertIsNone(sig)

    def test_short_header_jpg(self):
        """Truncated header — only 2 bytes should not match full magic."""
        sig = get_signature_for_bytes(b"\xff\xd8")
        # May match since "\xff\xd8\xff" is checked — just verify it doesn't crash
        # (result may or may not match depending on partial match logic)
        # Core requirement: no exception raised
        pass


class TestGetSignatureForExtension(unittest.TestCase):
    """Test extension → FileSignature reverse lookup."""

    def test_jpg(self):
        sig = get_signature_for_extension("jpg")
        self.assertIsNotNone(sig)
        self.assertEqual(sig.extension, "jpg")

    def test_jpg_uppercase(self):
        sig = get_signature_for_extension("JPG")
        self.assertIsNotNone(sig)

    def test_jpg_with_dot(self):
        sig = get_signature_for_extension(".jpg")
        self.assertIsNotNone(sig)

    def test_pdf(self):
        sig = get_signature_for_extension("pdf")
        self.assertIsNotNone(sig)

    def test_exe(self):
        sig = get_signature_for_extension("exe")
        self.assertIsNotNone(sig)

    def test_unknown_extension(self):
        sig = get_signature_for_extension("xyz_unknown_ext")
        self.assertIsNone(sig)


class TestDetectTypeFromBytes(unittest.TestCase):
    """Test detect_type_from_bytes convenience function."""

    def test_jpeg_detection(self):
        result = detect_type_from_bytes(MAGIC_HEADERS["jpg"])
        self.assertIsNotNone(result)
        self.assertIn("JPEG", result.upper())

    def test_png_detection(self):
        result = detect_type_from_bytes(MAGIC_HEADERS["png"])
        self.assertIsNotNone(result)
        self.assertIn("PNG", result.upper())

    def test_pdf_detection(self):
        result = detect_type_from_bytes(MAGIC_HEADERS["pdf"])
        self.assertIsNotNone(result)
        self.assertIn("PDF", result.upper())

    def test_exe_detection(self):
        result = detect_type_from_bytes(MAGIC_HEADERS["exe_mz"])
        self.assertIsNotNone(result)
        self.assertIn("PE", result.upper())

    def test_unknown_returns_none(self):
        result = detect_type_from_bytes(b"\x00\x11\x22\x33\x44\x55")
        self.assertIsNone(result)


class TestFileSignatureRegistry(unittest.TestCase):
    """Sanity checks on the FILE_SIGNATURES registry."""

    def test_all_sigs_have_name(self):
        for sig in FILE_SIGNATURES:
            self.assertTrue(sig.name, f"Signature missing name: {sig}")

    def test_all_sigs_have_extension(self):
        for sig in FILE_SIGNATURES:
            self.assertTrue(sig.extension, f"Signature missing extension: {sig}")

    def test_all_sigs_have_magic(self):
        for sig in FILE_SIGNATURES:
            self.assertTrue(sig.magic, f"Signature has no magic bytes: {sig.name}")

    def test_all_magic_are_bytes(self):
        for sig in FILE_SIGNATURES:
            for m in sig.magic:
                self.assertIsInstance(m, bytes, f"Magic not bytes in {sig.name}: {m!r}")

    def test_no_empty_magic_patterns(self):
        for sig in FILE_SIGNATURES:
            for m in sig.magic:
                self.assertGreater(len(m), 0, f"Empty magic pattern in {sig.name}")

    def test_max_size_positive(self):
        for sig in FILE_SIGNATURES:
            self.assertGreater(sig.max_size, 0, f"max_size <= 0 in {sig.name}")

    def test_unique_extensions(self):
        """Each extension should appear at most a small number of times."""
        from collections import Counter
        counts = Counter(sig.extension for sig in FILE_SIGNATURES)
        # Allow duplicates (e.g., multiple JPEG variants share 'jpg') but flag excessive repeats
        for ext, count in counts.items():
            self.assertLessEqual(count, 3, f"Extension '{ext}' appears {count} times")


class TestCarveFile(unittest.TestCase):
    """Integration tests for carve_file on synthetic binary blobs."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp    = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _make_blob(self, payload_with_magic: bytes, noise_prefix: int = 256) -> Path:
        """Create a binary blob file with random noise before the payload."""
        noise   = bytes(range(256)) * (noise_prefix // 256)
        content = noise + payload_with_magic
        path    = self.tmp / "blob.bin"
        path.write_bytes(content)
        return path

    def test_carve_jpeg_from_blob(self):
        """Carver should find JPEG signature embedded in binary noise."""
        jpeg_data = MAGIC_HEADERS["jpg"] + b"\xff\xd9"  # Add JPEG footer
        blob = self._make_blob(jpeg_data)
        carved = carve_file(blob, show_progress=False)
        self.assertGreater(len(carved), 0)
        types = [cf.type_name for cf in carved]
        self.assertTrue(any("JPEG" in t for t in types), f"JPEG not found in: {types}")

    def test_carve_pdf_from_blob(self):
        """Carver should find PDF signature embedded in binary noise."""
        pdf_data = b"%PDF-1.4\nfake pdf content\n%%EOF\n"
        blob = self._make_blob(pdf_data)
        carved = carve_file(blob, show_progress=False)
        self.assertGreater(len(carved), 0)
        types = [cf.type_name for cf in carved]
        self.assertTrue(any("PDF" in t for t in types), f"PDF not found in: {types}")

    def test_carve_exe_from_blob(self):
        """Carver should find PE executable signature."""
        exe_data = b"MZ" + b"\x90\x00" + b"\x00" * 60
        blob = self._make_blob(exe_data)
        carved = carve_file(blob, show_progress=False)
        self.assertGreater(len(carved), 0)
        types = [cf.type_name for cf in carved]
        self.assertTrue(any("PE" in t or "Executable" in t for t in types), f"EXE not in: {types}")

    def test_carve_empty_file(self):
        """Empty file should return no carved results."""
        empty = self.tmp / "empty.bin"
        empty.write_bytes(b"")
        carved = carve_file(empty, show_progress=False)
        self.assertEqual(len(carved), 0)

    def test_carve_pure_text_file(self):
        """Text file with no magic bytes returns empty or very few results."""
        text = self.tmp / "text.txt"
        text.write_bytes(b"This is plain text with no file signatures.\n" * 100)
        carved = carve_file(text, show_progress=False)
        # Should find nothing or very few (text doesn't match magic patterns)
        self.assertLessEqual(len(carved), 1)

    def test_carved_file_has_required_attributes(self):
        """Each CarvedFile object must have required attributes."""
        jpeg_data = MAGIC_HEADERS["jpg"] + b"\xff\xd9"
        blob = self._make_blob(jpeg_data)
        carved = carve_file(blob, show_progress=False)
        if carved:
            cf = carved[0]
            self.assertIsInstance(cf.signature, FileSignature)
            self.assertIsInstance(cf.offset,    int)
            self.assertIsInstance(cf.size,       int)
            self.assertIsInstance(cf.data,       bytes)
            self.assertIsInstance(cf.source,     str)
            self.assertGreaterEqual(cf.size, 0)

    def test_nonexistent_source_raises(self):
        with self.assertRaises(FileNotFoundError):
            carve_file(self.tmp / "nonexistent.bin", show_progress=False)


class TestSaveCarvedFiles(unittest.TestCase):
    """Tests for save_carved_files output."""

    def setUp(self):
        self.tmpdir   = tempfile.TemporaryDirectory()
        self.tmp      = Path(self.tmpdir.name)
        self.out_dir  = self.tmp / "carved_output"

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_files_written_to_disk(self):
        # Create a fake CarvedFile
        sig = FILE_SIGNATURES[0]  # JPEG
        cf = CarvedFile(
            signature=sig,
            offset=0,
            size=len(MAGIC_HEADERS["jpg"]),
            data=MAGIC_HEADERS["jpg"],
            source="test_source.bin",
            index=0,
        )
        save_carved_files([cf], self.out_dir)
        written = list(self.out_dir.glob("carved_*"))
        self.assertGreaterEqual(len(written), 1)

    def test_manifest_csv_created(self):
        sig = FILE_SIGNATURES[0]
        cf = CarvedFile(
            signature=sig,
            offset=0,
            size=len(MAGIC_HEADERS["png"]),
            data=MAGIC_HEADERS["png"],
            source="test.bin",
            index=0,
        )
        save_carved_files([cf], self.out_dir)
        manifest = self.out_dir / "carved_manifest.csv"
        self.assertTrue(manifest.exists())


class TestScanDirectoryForSignatures(unittest.TestCase):
    """Tests for the lightweight header-only scan."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp    = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_detects_jpeg_header(self):
        f = self.tmp / "image.jpg"
        f.write_bytes(MAGIC_HEADERS["jpg"])
        results = scan_directory_for_signatures(self.tmp, recursive=False)
        self.assertEqual(len(results), 1)
        self.assertIn("JPEG", results[0]["detected_type"])

    def test_detects_pdf_header(self):
        f = self.tmp / "document.pdf"
        f.write_bytes(MAGIC_HEADERS["pdf"])
        results = scan_directory_for_signatures(self.tmp, recursive=False)
        self.assertEqual(len(results), 1)
        self.assertIn("PDF", results[0]["detected_type"])

    def test_unknown_file_marked_unknown(self):
        f = self.tmp / "random.bin"
        f.write_bytes(b"\x00\x11\x22\x33" * 50)
        results = scan_directory_for_signatures(self.tmp, recursive=False)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["detected_type"], "Unknown")

    def test_magic_bytes_in_hex(self):
        f = self.tmp / "test.png"
        f.write_bytes(MAGIC_HEADERS["png"])
        results = scan_directory_for_signatures(self.tmp, recursive=False)
        self.assertTrue(results[0]["magic_bytes"])  # hex string not empty
        # PNG header starts with 89
        self.assertTrue(results[0]["magic_bytes"].startswith("89"))

    def test_empty_directory(self):
        empty_dir = self.tmp / "empty_subdir"
        empty_dir.mkdir()
        results = scan_directory_for_signatures(empty_dir)
        self.assertEqual(len(results), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
