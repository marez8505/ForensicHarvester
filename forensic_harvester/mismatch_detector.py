"""
ForensicHarvester - mismatch_detector.py
Anti-forensics detection via file extension vs. magic byte mismatch analysis.

File extension spoofing is a common anti-forensics technique where an attacker
renames a file to disguise its true type (e.g., an executable renamed to .jpg
to evade file type filters). This module detects such mismatches by comparing
each file's extension against the actual file type determined by its magic bytes.

Supports pure-Python magic byte detection with an optional python-magic/libmagic
backend for enhanced accuracy.
"""

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .file_carver import FILE_SIGNATURES, get_signature_for_bytes, get_signature_for_extension
from .utils import collect_files, human_readable_size, safe_file_size

logger = logging.getLogger("forensic_harvester.mismatch_detector")


# ─── python-magic Backend (optional) ──────────────────────────────────────────

try:
    import magic as _magic_lib
    _MAGIC_AVAILABLE = True
    logger.debug("python-magic available — enhanced MIME type detection enabled")
except ImportError:
    _MAGIC_AVAILABLE = False
    logger.debug("python-magic not installed — using pure-Python magic byte detection")


def _detect_mime_via_magic_lib(file_path: Path) -> Optional[str]:
    """
    Detect MIME type using python-magic (libmagic wrapper).

    Args:
        file_path: Path to the file.

    Returns:
        MIME type string (e.g., 'image/jpeg'), or None on error.
    """
    if not _MAGIC_AVAILABLE:
        return None
    try:
        return _magic_lib.from_file(str(file_path), mime=True)
    except Exception as exc:
        logger.debug("python-magic failed for %s: %s", file_path.name, exc)
        return None


# ─── Extension → MIME Type Map ─────────────────────────────────────────────────

# Maps common file extensions to their expected MIME type(s) and magic-byte signature
EXTENSION_TO_TYPES: Dict[str, Dict] = {
    # Images
    "jpg":   {"mime": ["image/jpeg"],               "signature_ext": "jpg"},
    "jpeg":  {"mime": ["image/jpeg"],               "signature_ext": "jpg"},
    "png":   {"mime": ["image/png"],                "signature_ext": "png"},
    "gif":   {"mime": ["image/gif"],                "signature_ext": "gif"},
    "bmp":   {"mime": ["image/bmp", "image/x-bmp"], "signature_ext": "bmp"},
    "webp":  {"mime": ["image/webp"],               "signature_ext": None},
    "tiff":  {"mime": ["image/tiff"],               "signature_ext": None},
    "tif":   {"mime": ["image/tiff"],               "signature_ext": None},

    # Documents
    "pdf":   {"mime": ["application/pdf"],          "signature_ext": "pdf"},
    "docx":  {"mime": ["application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        "application/zip"],          "signature_ext": "zip"},
    "xlsx":  {"mime": ["application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        "application/zip"],          "signature_ext": "zip"},
    "pptx":  {"mime": ["application/vnd.openxmlformats-officedocument.presentationml.presentation",
                        "application/zip"],          "signature_ext": "zip"},
    "odt":   {"mime": ["application/vnd.oasis.opendocument.text",
                        "application/zip"],          "signature_ext": "zip"},

    # Archives
    "zip":   {"mime": ["application/zip", "application/x-zip-compressed"],
                                                     "signature_ext": "zip"},
    "rar":   {"mime": ["application/x-rar-compressed", "application/vnd.rar"],
                                                     "signature_ext": "rar"},
    "7z":    {"mime": ["application/x-7z-compressed"], "signature_ext": "7z"},
    "gz":    {"mime": ["application/gzip"],          "signature_ext": None},
    "tar":   {"mime": ["application/x-tar"],         "signature_ext": None},

    # Executables
    "exe":   {"mime": ["application/x-dosexec", "application/x-msdownload",
                        "application/vnd.microsoft.portable-executable"],
                                                     "signature_ext": "exe"},
    "dll":   {"mime": ["application/x-dosexec"],    "signature_ext": "exe"},
    "sys":   {"mime": ["application/x-dosexec"],    "signature_ext": "exe"},
    "elf":   {"mime": ["application/x-executable", "application/x-elf"],
                                                     "signature_ext": "elf"},
    "so":    {"mime": ["application/x-sharedlib"],  "signature_ext": "elf"},

    # Audio/Video
    "mp3":   {"mime": ["audio/mpeg"],               "signature_ext": "mp3"},
    "mp4":   {"mime": ["video/mp4"],                "signature_ext": "mp4"},

    # Databases
    "sqlite": {"mime": ["application/x-sqlite3"],   "signature_ext": "sqlite"},
    "db":    {"mime": ["application/x-sqlite3"],    "signature_ext": "sqlite"},
}


# ─── Mismatch Result ────────────────────────────────────────────────────────────

@dataclass
class MismatchResult:
    """
    Represents the result of a file extension vs. magic byte comparison.

    Attributes:
        file_path:      Path to the inspected file.
        extension:      Declared file extension.
        detected_type:  File type name detected from magic bytes.
        detected_ext:   Extension corresponding to detected type.
        is_mismatch:    True if declared extension doesn't match actual type.
        confidence:     'HIGH' | 'MEDIUM' | 'LOW' — mismatch confidence level.
        magic_bytes:    First 8 bytes in hex.
        size_bytes:     File size in bytes.
        details:        Human-readable explanation.
        mime_type:      MIME type if python-magic is available.
    """
    file_path:     Path
    extension:     str
    detected_type: str
    detected_ext:  str
    is_mismatch:   bool
    confidence:    str
    magic_bytes:   str
    size_bytes:    int
    details:       str
    mime_type:     Optional[str] = None

    @property
    def filename(self) -> str:
        return self.file_path.name

    @property
    def size_human(self) -> str:
        return human_readable_size(self.size_bytes)

    def to_dict(self) -> Dict:
        return {
            "filename":       self.filename,
            "path":           str(self.file_path),
            "extension":      self.extension,
            "detected_type":  self.detected_type,
            "detected_ext":   self.detected_ext,
            "is_mismatch":    self.is_mismatch,
            "confidence":     self.confidence,
            "magic_bytes":    self.magic_bytes,
            "size_bytes":     self.size_bytes,
            "size_human":     self.size_human,
            "mime_type":      self.mime_type,
            "details":        self.details,
        }


# ─── Core Detection Logic ──────────────────────────────────────────────────────

def inspect_file(file_path: Path) -> MismatchResult:
    """
    Compare a file's extension against its actual content via magic byte analysis.

    Detection strategy:
    1. Read the first 512 bytes of the file.
    2. Match against all known file signatures in FILE_SIGNATURES.
    3. Cross-reference the declared extension against the detected type.
    4. Optionally enhance detection with python-magic if available.

    Args:
        file_path: Path to the file to inspect.

    Returns:
        MismatchResult populated with inspection findings.
    """
    file_path = Path(file_path)
    declared_ext = file_path.suffix.lower().lstrip(".")
    size         = safe_file_size(file_path)

    # Read file header
    try:
        header = file_path.read_bytes()[:512]
    except (OSError, PermissionError) as exc:
        logger.warning("Cannot read %s: %s", file_path.name, exc)
        return MismatchResult(
            file_path=file_path,
            extension=declared_ext,
            detected_type="Unreadable",
            detected_ext="",
            is_mismatch=False,
            confidence="LOW",
            magic_bytes="",
            size_bytes=size,
            details=f"Cannot read file: {exc}",
        )

    magic_hex = header[:8].hex()

    # python-magic MIME detection (best effort)
    mime_type = _detect_mime_via_magic_lib(file_path)

    # Pure-Python signature detection
    sig = get_signature_for_bytes(header)

    if sig is None:
        # Unknown magic bytes — not necessarily a mismatch, just unrecognized
        return MismatchResult(
            file_path=file_path,
            extension=declared_ext,
            detected_type="Unknown / Text / Binary",
            detected_ext="",
            is_mismatch=False,
            confidence="LOW",
            magic_bytes=magic_hex,
            size_bytes=size,
            details="File type not recognized from magic bytes (text or unknown binary).",
            mime_type=mime_type,
        )

    detected_ext  = sig.extension
    detected_name = sig.name

    # Determine if there is a mismatch
    is_mismatch, confidence, details = _evaluate_mismatch(
        declared_ext, detected_ext, detected_name, sig, mime_type, file_path
    )

    if is_mismatch:
        logger.warning(
            "MISMATCH [%s]: %s claims .%s but is %s (magic: %s)",
            confidence, file_path.name, declared_ext, detected_name, magic_hex
        )

    return MismatchResult(
        file_path=file_path,
        extension=declared_ext,
        detected_type=detected_name,
        detected_ext=detected_ext,
        is_mismatch=is_mismatch,
        confidence=confidence,
        magic_bytes=magic_hex,
        size_bytes=size,
        details=details,
        mime_type=mime_type,
    )


def _evaluate_mismatch(
    declared_ext: str,
    detected_ext: str,
    detected_name: str,
    sig: object,
    mime_type: Optional[str],
    file_path: Path,
) -> Tuple[bool, str, str]:
    """
    Evaluate whether a declared extension matches the detected type and assign confidence.

    Rules:
    - HIGH: Extension and detected type are from completely different categories
      (e.g., .jpg but actually a Windows PE executable).
    - MEDIUM: Extension is in the same family but slightly off
      (e.g., .docx and .zip — DOCX uses ZIP container; still flags, lower confidence).
    - LOW: Ambiguous or unknown — not flagged as mismatch.

    Args:
        declared_ext:  Extension the file uses (no dot).
        detected_ext:  Extension inferred from magic bytes.
        detected_name: Human-readable detected type name.
        sig:           FileSignature of detected type.
        mime_type:     MIME type from python-magic (may be None).
        file_path:     File path (for context).

    Returns:
        Tuple of (is_mismatch, confidence, details_string).
    """
    # Normalize
    declared_ext = declared_ext.lower()
    detected_ext = detected_ext.lower()

    # Exact match — no mismatch
    if declared_ext == detected_ext:
        return False, "N/A", f"Extension '.{declared_ext}' matches detected type '{detected_name}'."

    # Check if declared extension is a known alias for the detected type
    # e.g., .jpeg == .jpg; .docx/.xlsx/.pptx all use ZIP containers
    type_info = EXTENSION_TO_TYPES.get(declared_ext)
    if type_info:
        expected_sig_ext = type_info.get("signature_ext")
        if expected_sig_ext == detected_ext:
            return (
                False, "N/A",
                f"Extension '.{declared_ext}' is a known alias/variant of '{detected_name}'."
            )

    # Category-based mismatch scoring
    executable_exts = {"exe", "elf", "dll", "sys", "so", "bat", "cmd", "com"}
    image_exts       = {"jpg", "jpeg", "png", "gif", "bmp", "tiff", "tif", "webp", "ico"}
    archive_exts     = {"zip", "rar", "7z", "tar", "gz", "bz2"}
    document_exts    = {"pdf", "docx", "xlsx", "pptx", "odt", "doc", "xls"}
    media_exts       = {"mp3", "mp4", "avi", "mkv", "wav", "flac", "ogg"}
    data_exts        = {"sqlite", "db", "sql"}

    def _category(ext: str) -> str:
        if ext in executable_exts:  return "executable"
        if ext in image_exts:       return "image"
        if ext in archive_exts:     return "archive"
        if ext in document_exts:    return "document"
        if ext in media_exts:       return "media"
        if ext in data_exts:        return "data"
        return "other"

    decl_cat = _category(declared_ext)
    det_cat  = _category(detected_ext)

    # Highest-severity case: file claims to be image/document but is executable
    if det_cat == "executable" and decl_cat != "executable":
        return (
            True, "HIGH",
            f"CRITICAL: File claims to be '.{declared_ext}' ({decl_cat}) "
            f"but magic bytes identify it as a {detected_name} (executable). "
            f"This is a strong indicator of anti-forensics / malware masquerading."
        )

    # Executable claims to be something innocent
    if decl_cat == "executable" and det_cat != "executable":
        return (
            True, "HIGH",
            f"File has executable extension '.{declared_ext}' "
            f"but content matches '{detected_name}'. May indicate a misleadingly-named file."
        )

    # Cross-category mismatch (e.g., .jpg that's actually a PDF)
    if decl_cat != det_cat and decl_cat != "other" and det_cat != "other":
        return (
            True, "HIGH",
            f"Extension '.{declared_ext}' ({decl_cat}) does not match "
            f"detected type '{detected_name}' ({det_cat}). "
            f"Magic bytes: {file_path.read_bytes()[:4].hex() if file_path.exists() else 'N/A'}."
        )

    # Office formats use ZIP — flag as MEDIUM, not critical
    if (declared_ext in {"docx", "xlsx", "pptx", "odt"} and detected_ext == "zip"):
        return (
            False, "N/A",
            f"'.{declared_ext}' uses ZIP container format — not a mismatch."
        )

    if (det_cat == "archive" and decl_cat in {"document"}):
        return (
            True, "MEDIUM",
            f"Extension '.{declared_ext}' ({decl_cat}) but file detected as "
            f"'{detected_name}' ({det_cat}). May be a packed/archived document."
        )

    # Fallback: different extension but uncertain classification
    return (
        True, "MEDIUM",
        f"Declared extension '.{declared_ext}' does not match detected type "
        f"'{detected_name}' (magic extension: .{detected_ext})."
    )


# ─── Batch Detection ────────────────────────────────────────────────────────────

def scan_directory_for_mismatches(
    target: Path,
    recursive: bool = True,
    mismatches_only: bool = False,
    show_progress: bool = True,
) -> List[MismatchResult]:
    """
    Scan an entire directory for file extension/content mismatches.

    Args:
        target: Root directory to scan.
        recursive: Whether to recurse into subdirectories.
        mismatches_only: If True, return only files with detected mismatches.
        show_progress: Display progress bar.

    Returns:
        List of MismatchResult objects (all files, or mismatches only).
    """
    from .utils import ProgressBar

    files = collect_files(target, recursive=recursive)
    results: List[MismatchResult] = []

    if not files:
        logger.warning("No files found in: %s", target)
        return results

    logger.info(
        "Scanning %d file(s) for extension mismatches%s",
        len(files),
        " (mismatches only)" if mismatches_only else "",
    )
    progress = ProgressBar(len(files), prefix="Mismatch") if show_progress else None

    for file_path in files:
        result = inspect_file(file_path)
        if not mismatches_only or result.is_mismatch:
            results.append(result)
        if progress:
            progress.update(label=file_path.name[:30])

    mismatch_count = sum(1 for r in results if r.is_mismatch)
    high_conf      = sum(1 for r in results if r.is_mismatch and r.confidence == "HIGH")
    logger.info(
        "Mismatch scan complete: %d/%d suspicious (%d HIGH confidence)",
        mismatch_count, len(files), high_conf
    )

    return results
