"""
Unit tests for forensic_harvester.hash_engine

Tests verify:
- Correct MD5 and SHA-256 digests against known values
- Dual-hash single-pass efficiency (both hashes match individual calls)
- Streaming hash of larger data (correct chunked behavior)
- In-memory bytes hashing
- Manifest save / load round-trip
- Verification logic: MATCH, MISMATCH, MISSING, NEW statuses
- Graceful handling of permission/read errors
"""

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

# Allow running tests from project root without install
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forensic_harvester.hash_engine import (
    compute_hash,
    compute_dual_hash,
    compute_hash_from_bytes,
    hash_directory,
    hash_directory_dual,
    save_manifest,
    load_manifest,
    verify_against_manifest,
)


# ─── Known-Answer Test Vectors ──────────────────────────────────────────────────

# NIST / RFC test vectors
_KNOWN = {
    b"":       {
        "md5":    "d41d8cd98f00b204e9800998ecf8427e",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "sha1":   "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    },
    b"abc":    {
        "md5":    "900150983cd24fb0d6963f7d28e17f72",
        "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "sha1":   "a9993e364706816aba3e25717850c26c9cd0d89d",
    },
    b"ForensicHarvester": {
        "md5":    hashlib.md5(b"ForensicHarvester").hexdigest(),
        "sha256": hashlib.sha256(b"ForensicHarvester").hexdigest(),
    },
}


class TestComputeHashFromBytes(unittest.TestCase):
    """Tests for in-memory bytes hashing."""

    def test_empty_bytes_md5(self):
        result = compute_hash_from_bytes(b"", "md5")
        self.assertEqual(result, _KNOWN[b""]["md5"])

    def test_empty_bytes_sha256(self):
        result = compute_hash_from_bytes(b"", "sha256")
        self.assertEqual(result, _KNOWN[b""]["sha256"])

    def test_known_md5(self):
        result = compute_hash_from_bytes(b"abc", "md5")
        self.assertEqual(result, _KNOWN[b"abc"]["md5"])

    def test_known_sha256(self):
        result = compute_hash_from_bytes(b"abc", "sha256")
        self.assertEqual(result, _KNOWN[b"abc"]["sha256"])

    def test_known_sha1(self):
        result = compute_hash_from_bytes(b"abc", "sha1")
        self.assertEqual(result, _KNOWN[b"abc"]["sha1"])

    def test_known_sha512(self):
        expected = hashlib.sha512(b"abc").hexdigest()
        result = compute_hash_from_bytes(b"abc", "sha512")
        self.assertEqual(result, expected)

    def test_custom_payload(self):
        payload = b"ForensicHarvester"
        self.assertEqual(compute_hash_from_bytes(payload, "md5"),    _KNOWN[payload]["md5"])
        self.assertEqual(compute_hash_from_bytes(payload, "sha256"), _KNOWN[payload]["sha256"])

    def test_invalid_algorithm(self):
        with self.assertRaises(Exception):
            compute_hash(Path("/nonexistent"), "blake3_nonexistent_algo")


class TestComputeHashFile(unittest.TestCase):
    """Tests for file-based hash computation."""

    def setUp(self):
        self.tmpdir  = tempfile.TemporaryDirectory()
        self.tmp     = Path(self.tmpdir.name)
        # Write a test file with known content
        self.test_file = self.tmp / "test.bin"
        self.content   = b"Hello, ForensicHarvester!"
        self.test_file.write_bytes(self.content)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_sha256_matches_stdlib(self):
        expected = hashlib.sha256(self.content).hexdigest()
        result   = compute_hash(self.test_file, "sha256")
        self.assertEqual(result, expected)

    def test_md5_matches_stdlib(self):
        expected = hashlib.md5(self.content).hexdigest()
        result   = compute_hash(self.test_file, "md5")
        self.assertEqual(result, expected)

    def test_sha1_matches_stdlib(self):
        expected = hashlib.sha1(self.content).hexdigest()
        result   = compute_hash(self.test_file, "sha1")
        self.assertEqual(result, expected)

    def test_nonexistent_file_returns_none(self):
        result = compute_hash(self.tmp / "doesnotexist.bin", "sha256")
        self.assertIsNone(result)

    def test_empty_file(self):
        empty = self.tmp / "empty.bin"
        empty.write_bytes(b"")
        result = compute_hash(empty, "sha256")
        self.assertEqual(result, _KNOWN[b""]["sha256"])

    def test_large_file_streaming(self):
        """Verify hashing is consistent across chunk boundaries."""
        large = self.tmp / "large.bin"
        # Create 2 MB of pseudo-random repeating data
        data = (b"\xde\xad\xbe\xef" * 256) * 2048
        large.write_bytes(data)
        expected = hashlib.sha256(data).hexdigest()
        result   = compute_hash(large, "sha256")
        self.assertEqual(result, expected)


class TestComputeDualHash(unittest.TestCase):
    """Tests for the single-pass dual (MD5 + SHA-256) hashing."""

    def setUp(self):
        self.tmpdir  = tempfile.TemporaryDirectory()
        self.tmp     = Path(self.tmpdir.name)
        self.content = b"Dual hash test content 12345"
        self.f       = self.tmp / "dual.bin"
        self.f.write_bytes(self.content)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_dual_matches_individual(self):
        md5_dual, sha256_dual = compute_dual_hash(self.f)
        md5_individual    = compute_hash(self.f, "md5")
        sha256_individual = compute_hash(self.f, "sha256")
        self.assertEqual(md5_dual,    md5_individual)
        self.assertEqual(sha256_dual, sha256_individual)

    def test_both_values_present(self):
        md5, sha256 = compute_dual_hash(self.f)
        self.assertIsNotNone(md5)
        self.assertIsNotNone(sha256)
        self.assertEqual(len(md5),    32)   # MD5 hex = 32 chars
        self.assertEqual(len(sha256), 64)   # SHA-256 hex = 64 chars

    def test_nonexistent_returns_none_tuple(self):
        md5, sha256 = compute_dual_hash(self.tmp / "ghost.bin")
        self.assertIsNone(md5)
        self.assertIsNone(sha256)


class TestHashDirectory(unittest.TestCase):
    """Tests for directory batch hashing."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp    = Path(self.tmpdir.name)
        # Create test file tree
        (self.tmp / "subdir").mkdir()
        self.files = {
            self.tmp / "a.txt":          b"file A content",
            self.tmp / "b.bin":          b"\xff\xd8\xff\xe0" + b"\x00" * 100,
            self.tmp / "subdir" / "c.txt": b"nested file content",
        }
        for path, content in self.files.items():
            path.write_bytes(content)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_returns_all_files(self):
        results = hash_directory(self.tmp, "sha256", show_progress=False)
        self.assertEqual(len(results), 3)

    def test_non_recursive_skips_subdir(self):
        results = hash_directory(self.tmp, "sha256", recursive=False, show_progress=False)
        self.assertEqual(len(results), 2)

    def test_each_result_has_hash(self):
        results = hash_directory(self.tmp, "sha256", show_progress=False)
        for r in results:
            self.assertIn("sha256", r)
            self.assertIsNotNone(r["sha256"])

    def test_dual_hash_directory(self):
        results = hash_directory_dual(self.tmp, show_progress=False)
        for r in results:
            self.assertIn("md5",    r)
            self.assertIn("sha256", r)
            self.assertIsNotNone(r["md5"])
            self.assertIsNotNone(r["sha256"])

    def test_single_file_target(self):
        f = self.tmp / "a.txt"
        results = hash_directory(f, "sha256", show_progress=False)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["sha256"], hashlib.sha256(b"file A content").hexdigest())


class TestManifestAndVerification(unittest.TestCase):
    """Tests for manifest save/load and verification workflows."""

    def setUp(self):
        self.tmpdir  = tempfile.TemporaryDirectory()
        self.tmp     = Path(self.tmpdir.name)
        self.workdir = self.tmp / "evidence"
        self.workdir.mkdir()
        self.manifest_dir = self.tmp / "manifests"
        self.manifest_dir.mkdir()

        self.files = {
            "file1.txt": b"evidence file 1",
            "file2.bin": b"\x89PNG\r\n\x1a\nfake png data",
        }
        for name, content in self.files.items():
            (self.workdir / name).write_bytes(content)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_save_and_load_manifest(self):
        results   = hash_directory(self.workdir, "sha256", show_progress=False)
        mpath     = self.manifest_dir / "manifest.json"
        save_manifest(results, mpath, algorithm="sha256")

        self.assertTrue(mpath.exists())
        loaded = load_manifest(mpath)
        self.assertEqual(loaded["tool"],      "ForensicHarvester")
        self.assertEqual(loaded["algorithm"], "sha256")
        self.assertEqual(len(loaded["entries"]), 2)

    def test_manifest_verify_all_match(self):
        results = hash_directory(self.workdir, "sha256", show_progress=False)
        mpath   = self.manifest_dir / "manifest.json"
        save_manifest(results, mpath, algorithm="sha256")

        verification = verify_against_manifest(self.workdir, mpath, show_progress=False)
        statuses = {r["status"] for r in verification}
        self.assertIn("MATCH", statuses)
        self.assertNotIn("MISMATCH", statuses)

    def test_manifest_verify_detects_modification(self):
        results = hash_directory(self.workdir, "sha256", show_progress=False)
        mpath   = self.manifest_dir / "manifest.json"
        save_manifest(results, mpath, algorithm="sha256")

        # Tamper with one file
        (self.workdir / "file1.txt").write_bytes(b"TAMPERED CONTENT")

        verification = verify_against_manifest(self.workdir, mpath, show_progress=False)
        mismatch = [r for r in verification if r["status"] == "MISMATCH"]
        self.assertEqual(len(mismatch), 1)
        self.assertIn("file1.txt", mismatch[0]["path"])

    def test_manifest_verify_detects_missing_file(self):
        results = hash_directory(self.workdir, "sha256", show_progress=False)
        mpath   = self.manifest_dir / "manifest.json"
        save_manifest(results, mpath, algorithm="sha256")

        # Delete a file
        (self.workdir / "file2.bin").unlink()

        verification = verify_against_manifest(self.workdir, mpath, show_progress=False)
        missing = [r for r in verification if r["status"] == "MISSING"]
        self.assertTrue(len(missing) >= 1)

    def test_manifest_verify_detects_new_file(self):
        results = hash_directory(self.workdir, "sha256", show_progress=False)
        mpath   = self.manifest_dir / "manifest.json"
        save_manifest(results, mpath, algorithm="sha256")

        # Add a new file not in the manifest
        (self.workdir / "new_file.txt").write_bytes(b"new evidence")

        verification = verify_against_manifest(self.workdir, mpath, show_progress=False)
        new_files = [r for r in verification if r["status"] == "NEW"]
        self.assertEqual(len(new_files), 1)

    def test_load_nonexistent_manifest_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_manifest(self.manifest_dir / "nonexistent.json")


if __name__ == "__main__":
    unittest.main(verbosity=2)
