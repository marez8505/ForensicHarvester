"""
ForensicHarvester - hash_engine.py
Cryptographic hashing for forensic chain-of-custody verification.

Computes MD5 and SHA-256 digests in a streaming fashion (memory-safe for
large disk images). Supports hash list verification against a known-good
manifest file.
"""

import hashlib
import json
import logging
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .utils import CHUNK_SIZE, ProgressBar, collect_files, human_readable_size, safe_file_size

logger = logging.getLogger("forensic_harvester.hash_engine")


# ─── Supported Algorithms ──────────────────────────────────────────────────────

SUPPORTED_ALGORITHMS: Dict[str, str] = {
    "md5":    "MD5",
    "sha1":   "SHA-1",
    "sha256": "SHA-256",
    "sha512": "SHA-512",
}


# ─── Core Hash Functions ───────────────────────────────────────────────────────

def compute_hash(file_path: Path, algorithm: str = "sha256") -> Optional[str]:
    """
    Compute the cryptographic hash of a file using streaming reads.

    Reads the file in chunks to handle arbitrarily large files without
    loading the entire contents into memory.

    Args:
        file_path: Path to the file to hash.
        algorithm: Hash algorithm name ('md5', 'sha1', 'sha256', 'sha512').

    Returns:
        Hex-encoded digest string, or None if the file could not be read.

    Raises:
        ValueError: If the requested algorithm is not supported.
    """
    algorithm = algorithm.lower().replace("-", "")
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(
            f"Unsupported algorithm '{algorithm}'. "
            f"Choose from: {', '.join(SUPPORTED_ALGORITHMS)}"
        )

    try:
        hasher = hashlib.new(algorithm)
        with open(file_path, "rb") as fh:
            while chunk := fh.read(CHUNK_SIZE):
                hasher.update(chunk)
        digest = hasher.hexdigest()
        logger.debug("%s hash for %s: %s", algorithm.upper(), file_path.name, digest)
        return digest
    except PermissionError:
        logger.warning("Permission denied reading file for hashing: %s", file_path)
        return None
    except OSError as exc:
        logger.error("OS error hashing %s: %s", file_path, exc)
        return None


def compute_dual_hash(file_path: Path) -> Tuple[Optional[str], Optional[str]]:
    """
    Compute both MD5 and SHA-256 hashes in a single file read pass.

    This is more efficient than calling compute_hash twice, as the file
    is only read once and both hashers are updated simultaneously.

    Args:
        file_path: Path to the file to hash.

    Returns:
        Tuple of (md5_hex, sha256_hex). Either may be None on error.
    """
    md5_hasher    = hashlib.md5()
    sha256_hasher = hashlib.sha256()

    try:
        with open(file_path, "rb") as fh:
            while chunk := fh.read(CHUNK_SIZE):
                md5_hasher.update(chunk)
                sha256_hasher.update(chunk)
        return md5_hasher.hexdigest(), sha256_hasher.hexdigest()
    except PermissionError:
        logger.warning("Permission denied: %s", file_path)
        return None, None
    except OSError as exc:
        logger.error("OS error reading %s: %s", file_path, exc)
        return None, None


def compute_hash_from_bytes(data: bytes, algorithm: str = "sha256") -> str:
    """
    Compute hash of in-memory bytes.

    Useful for hashing carved file fragments without writing them to disk.

    Args:
        data: Raw bytes to hash.
        algorithm: Hash algorithm name.

    Returns:
        Hex-encoded digest string.
    """
    algorithm = algorithm.lower().replace("-", "")
    hasher = hashlib.new(algorithm)
    hasher.update(data)
    return hasher.hexdigest()


# ─── Directory Hashing ─────────────────────────────────────────────────────────

def hash_directory(
    target: Path,
    algorithm: str = "sha256",
    recursive: bool = True,
    show_progress: bool = True,
) -> List[Dict]:
    """
    Compute cryptographic hashes for all files in a directory.

    Args:
        target: Root directory (or single file) to process.
        algorithm: Hash algorithm to use.
        recursive: Whether to recurse into subdirectories.
        show_progress: Whether to display a progress bar.

    Returns:
        List of dicts, each containing:
            - path (str): Relative file path
            - size_bytes (int): File size
            - size_human (str): Human-readable size
            - {algorithm} (str | None): Computed hash digest
            - error (str | None): Error message if hashing failed
    """
    files = collect_files(target, recursive=recursive)
    results = []

    if not files:
        logger.warning("No files found in target: %s", target)
        return results

    logger.info(
        "Hashing %d file(s) in %s using %s",
        len(files),
        target,
        SUPPORTED_ALGORITHMS.get(algorithm.lower(), algorithm.upper()),
    )

    progress = ProgressBar(len(files), prefix="Hashing") if show_progress else None

    for file_path in files:
        size = safe_file_size(file_path)
        digest = compute_hash(file_path, algorithm)

        try:
            rel_path = str(file_path.relative_to(target if target.is_dir() else target.parent))
        except ValueError:
            rel_path = str(file_path)

        record: Dict = {
            "path":        rel_path,
            "absolute_path": str(file_path.resolve()),
            "size_bytes":  size,
            "size_human":  human_readable_size(size),
            algorithm:     digest,
            "error":       None if digest is not None else f"Could not read file",
        }
        results.append(record)

        if progress:
            progress.update(label=file_path.name[:30])

    logger.info("Hashing complete: %d/%d successful", sum(1 for r in results if r.get(algorithm)), len(results))
    return results


def hash_directory_dual(
    target: Path,
    recursive: bool = True,
    show_progress: bool = True,
) -> List[Dict]:
    """
    Compute MD5 + SHA-256 for all files in a directory in a single pass.

    Args:
        target: Root directory or single file.
        recursive: Recurse into subdirectories.
        show_progress: Display progress bar.

    Returns:
        List of dicts with 'md5', 'sha256', 'path', 'size_bytes', 'size_human', 'error'.
    """
    files = collect_files(target, recursive=recursive)
    results = []

    if not files:
        logger.warning("No files found in: %s", target)
        return results

    logger.info("Dual-hash (MD5 + SHA-256) of %d file(s) in %s", len(files), target)
    progress = ProgressBar(len(files), prefix="Dual-hashing") if show_progress else None

    for file_path in files:
        size = safe_file_size(file_path)
        md5, sha256 = compute_dual_hash(file_path)

        try:
            rel_path = str(file_path.relative_to(target if target.is_dir() else target.parent))
        except ValueError:
            rel_path = str(file_path)

        record: Dict = {
            "path":          rel_path,
            "absolute_path": str(file_path.resolve()),
            "size_bytes":    size,
            "size_human":    human_readable_size(size),
            "md5":           md5,
            "sha256":        sha256,
            "error":         None if (md5 and sha256) else "Could not read file",
        }
        results.append(record)

        if progress:
            progress.update(label=file_path.name[:30])

    return results


# ─── Manifest Verification ─────────────────────────────────────────────────────

def save_manifest(results: List[Dict], output_path: Path, algorithm: str = "sha256") -> None:
    """
    Save hash results to a JSON manifest file for future verification.

    Args:
        results: List of hash result dicts from hash_directory or hash_directory_dual.
        output_path: Path where the manifest JSON file should be written.
        algorithm: Primary algorithm name to record in manifest metadata.
    """
    manifest = {
        "tool":      "ForensicHarvester",
        "version":   "1.0.0",
        "algorithm": algorithm,
        "generated": __import__("datetime").datetime.now().isoformat(),
        "count":     len(results),
        "entries":   results,
    }
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    logger.info("Manifest saved to %s (%d entries)", output_path, len(results))


def load_manifest(manifest_path: Path) -> Dict:
    """
    Load a previously saved hash manifest from disk.

    Args:
        manifest_path: Path to the JSON manifest file.

    Returns:
        Parsed manifest dict.

    Raises:
        FileNotFoundError: If the manifest file does not exist.
        ValueError: If the manifest is malformed.
    """
    manifest_path = Path(manifest_path)
    if not manifest_path.exists():
        raise FileNotFoundError(f"Manifest not found: {manifest_path}")

    with open(manifest_path, "r", encoding="utf-8") as fh:
        try:
            return json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed manifest file: {exc}") from exc


def verify_against_manifest(
    target: Path,
    manifest_path: Path,
    show_progress: bool = True,
) -> List[Dict]:
    """
    Verify current file hashes against a previously saved manifest.

    Compares newly computed hashes to the stored values and reports
    any discrepancies (modified, missing, or new files).

    Args:
        target: Root directory containing files to verify.
        manifest_path: Path to the reference manifest JSON file.
        show_progress: Display progress bar.

    Returns:
        List of verification result dicts, each with:
            - path (str): File path
            - status (str): 'MATCH', 'MISMATCH', 'MISSING', or 'NEW'
            - expected (str | None): Hash from manifest
            - actual (str | None): Freshly computed hash
    """
    manifest = load_manifest(manifest_path)
    algorithm = manifest.get("algorithm", "sha256")
    entries   = {e["path"]: e for e in manifest.get("entries", [])}

    files = collect_files(target, recursive=True)
    verification_results = []

    progress = ProgressBar(len(files), prefix="Verifying") if show_progress else None
    checked_paths = set()

    for file_path in files:
        try:
            rel_path = str(file_path.relative_to(target if target.is_dir() else target.parent))
        except ValueError:
            rel_path = str(file_path)

        actual = compute_hash(file_path, algorithm)
        expected_entry = entries.get(rel_path)
        expected = expected_entry.get(algorithm) if expected_entry else None

        if expected is None:
            status = "NEW"
        elif actual is None:
            status = "MISSING"
        elif actual == expected:
            status = "MATCH"
        else:
            status = "MISMATCH"
            logger.warning("Hash mismatch for %s: expected %s, got %s", rel_path, expected, actual)

        verification_results.append({
            "path":     rel_path,
            "status":   status,
            "expected": expected,
            "actual":   actual,
        })
        checked_paths.add(rel_path)

        if progress:
            progress.update(label=file_path.name[:30])

    # Check for files in manifest that are now missing
    for path, entry in entries.items():
        if path not in checked_paths:
            verification_results.append({
                "path":     path,
                "status":   "MISSING",
                "expected": entry.get(algorithm),
                "actual":   None,
            })
            logger.warning("File from manifest no longer found: %s", path)

    match_count = sum(1 for r in verification_results if r["status"] == "MATCH")
    logger.info(
        "Verification: %d MATCH, %d MISMATCH, %d MISSING, %d NEW",
        match_count,
        sum(1 for r in verification_results if r["status"] == "MISMATCH"),
        sum(1 for r in verification_results if r["status"] == "MISSING"),
        sum(1 for r in verification_results if r["status"] == "NEW"),
    )

    return verification_results
