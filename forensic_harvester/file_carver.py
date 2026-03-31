"""
ForensicHarvester - file_carver.py
File carving engine for recovering files from raw byte streams.

File carving is the process of recovering files from raw binary data (such as
disk images or forensic dumps) by scanning for known file signatures (magic
bytes) rather than relying on filesystem metadata. This allows recovery of
deleted or hidden files even when the directory entries have been overwritten.

Supported signatures: JPEG, PNG, PDF, ZIP/DOCX/XLSX/PPTX, EXE/PE, GIF, BMP,
                      MP3, MP4, SQLite, ELF (Linux executables).
"""

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

from .utils import CHUNK_SIZE, ProgressBar, collect_files, human_readable_size

logger = logging.getLogger("forensic_harvester.file_carver")


# ─── File Signature Definitions ────────────────────────────────────────────────

@dataclass
class FileSignature:
    """
    Defines a file type's identifying byte patterns.

    Attributes:
        name:       Human-readable file type name.
        extension:  File extension to use when carving (without leading dot).
        magic:      Tuple of header byte sequences (any match is accepted).
        footer:     Optional tuple of trailer byte sequences to bound the carved region.
        max_size:   Maximum carved file size in bytes (safety cap, default 50 MB).
        offset:     Byte offset at which the magic bytes appear in the file header.
    """
    name:       str
    extension:  str
    magic:      Tuple[bytes, ...]
    footer:     Tuple[bytes, ...] = field(default_factory=tuple)
    max_size:   int = 50 * 1024 * 1024   # 50 MB default cap
    offset:     int = 0


# Registry of all supported file signatures
FILE_SIGNATURES: List[FileSignature] = [
    FileSignature(
        name="JPEG Image",
        extension="jpg",
        magic=(b"\xff\xd8\xff\xe0", b"\xff\xd8\xff\xe1", b"\xff\xd8\xff\xdb",
               b"\xff\xd8\xff\xee", b"\xff\xd8\xff"),
        footer=(b"\xff\xd9",),
        max_size=20 * 1024 * 1024,
    ),
    FileSignature(
        name="PNG Image",
        extension="png",
        magic=(b"\x89PNG\r\n\x1a\n",),
        footer=(b"IEND\xaeB`\x82",),
        max_size=20 * 1024 * 1024,
    ),
    FileSignature(
        name="GIF Image",
        extension="gif",
        magic=(b"GIF87a", b"GIF89a"),
        footer=(b"\x00\x3b",),
        max_size=10 * 1024 * 1024,
    ),
    FileSignature(
        name="BMP Image",
        extension="bmp",
        magic=(b"BM",),
        max_size=10 * 1024 * 1024,
    ),
    FileSignature(
        name="PDF Document",
        extension="pdf",
        magic=(b"%PDF",),
        footer=(b"%%EOF",),
        max_size=100 * 1024 * 1024,
    ),
    FileSignature(
        name="ZIP Archive / Office Document",
        extension="zip",
        magic=(b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
        footer=(b"PK\x05\x06",),
        max_size=200 * 1024 * 1024,
    ),
    FileSignature(
        name="Windows PE Executable",
        extension="exe",
        magic=(b"MZ",),
        max_size=50 * 1024 * 1024,
    ),
    FileSignature(
        name="ELF Executable",
        extension="elf",
        magic=(b"\x7fELF",),
        max_size=50 * 1024 * 1024,
    ),
    FileSignature(
        name="MP3 Audio",
        extension="mp3",
        magic=(b"\xff\xfb", b"\xff\xf3", b"\xff\xf2", b"ID3"),
        max_size=100 * 1024 * 1024,
    ),
    FileSignature(
        name="MP4 Video",
        extension="mp4",
        magic=(b"\x00\x00\x00\x18ftyp", b"\x00\x00\x00\x20ftyp",
               b"ftypisom", b"ftypmp42"),
        offset=4,
        max_size=500 * 1024 * 1024,
    ),
    FileSignature(
        name="SQLite Database",
        extension="sqlite",
        magic=(b"SQLite format 3\x00",),
        max_size=500 * 1024 * 1024,
    ),
    FileSignature(
        name="RAR Archive",
        extension="rar",
        magic=(b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00"),
        max_size=500 * 1024 * 1024,
    ),
    FileSignature(
        name="7-Zip Archive",
        extension="7z",
        magic=(b"7z\xbc\xaf'\x1c",),
        max_size=500 * 1024 * 1024,
    ),
]

# Lookup: first-byte → candidate signatures (fast pre-filter)
_FIRST_BYTE_INDEX: Dict[int, List[FileSignature]] = {}
for _sig in FILE_SIGNATURES:
    for _m in _sig.magic:
        _fb = _m[0]
        _FIRST_BYTE_INDEX.setdefault(_fb, [])
        if _sig not in _FIRST_BYTE_INDEX[_fb]:
            _FIRST_BYTE_INDEX[_fb].append(_sig)


# ─── Signature Matching Utilities ─────────────────────────────────────────────

def get_signature_for_bytes(header: bytes) -> Optional[FileSignature]:
    """
    Identify the file type for a given header byte sequence.

    Checks the first byte as a fast pre-filter, then tests all candidate
    magic byte patterns for that first byte value.

    Args:
        header: The leading bytes of the file (at least 16 bytes recommended).

    Returns:
        The matching FileSignature, or None if no signature matched.
    """
    if not header:
        return None

    candidates = _FIRST_BYTE_INDEX.get(header[0], [])
    for sig in candidates:
        for magic in sig.magic:
            start = sig.offset
            end   = start + len(magic)
            if header[start:end] == magic:
                return sig

    return None


def get_signature_for_extension(extension: str) -> Optional[FileSignature]:
    """
    Look up a FileSignature by file extension.

    Args:
        extension: File extension without leading dot (e.g., 'jpg', 'pdf').

    Returns:
        The first matching FileSignature, or None.
    """
    ext = extension.lower().lstrip(".")
    for sig in FILE_SIGNATURES:
        if sig.extension == ext:
            return sig
    return None


def detect_type_from_bytes(data: bytes) -> Optional[str]:
    """
    Return the human-readable type name for a byte sequence.

    Args:
        data: Raw bytes (reads first ~32 bytes for magic matching).

    Returns:
        File type name string, or None if unrecognized.
    """
    sig = get_signature_for_bytes(data[:64])
    return sig.name if sig else None


# ─── Stream Scanning ────────────────────────────────────────────────────────────

@dataclass
class CarvedFile:
    """Represents a file recovered through carving."""
    signature:    FileSignature
    offset:       int           # Byte offset where the signature was found
    size:         int           # Carved data size in bytes
    data:         bytes         # Raw carved bytes
    source:       str           # Source file/path the data was carved from
    index:        int           # Sequential index among all carved files
    saved_path:   Optional[Path] = None

    @property
    def extension(self) -> str:
        return self.signature.extension

    @property
    def type_name(self) -> str:
        return self.signature.name

    @property
    def size_human(self) -> str:
        return human_readable_size(self.size)


def _scan_buffer(
    buffer: bytes,
    source_label: str,
    global_offset: int = 0,
) -> Iterator[Tuple[FileSignature, int, bytes]]:
    """
    Scan a byte buffer for all known file signatures.

    Yields (signature, buffer_relative_offset, carved_bytes) for each match found.
    The caller is responsible for converting the relative offset to an absolute
    stream offset by adding global_offset.

    Args:
        buffer:        Raw bytes to scan.
        source_label:  Human-readable label for the data source (for logging).
        global_offset: Absolute offset of buffer[0] in the overall stream (for logging).

    Yields:
        Tuples of (FileSignature, buffer_relative_offset, carved_data).
    """
    length = len(buffer)

    for pos in range(length - 3):
        first_byte = buffer[pos]
        candidates = _FIRST_BYTE_INDEX.get(first_byte, [])

        for sig in candidates:
            for magic in sig.magic:
                start = pos + sig.offset
                end   = start + len(magic)
                if end > length:
                    continue
                if buffer[start:end] != magic:
                    continue

                # Found a signature match — carve the region
                absolute_pos = global_offset + pos
                logger.debug(
                    "Found %s signature at offset %d in %s",
                    sig.name, absolute_pos, source_label
                )

                # Determine end of carved region
                carve_end = min(pos + sig.max_size, length)

                # Try to use footer marker if available
                if sig.footer:
                    for footer in sig.footer:
                        footer_idx = buffer.find(footer, pos + len(magic))
                        if footer_idx != -1 and footer_idx < carve_end:
                            carve_end = footer_idx + len(footer)
                            break

                carved = buffer[pos:carve_end]
                if len(carved) >= 8:  # Minimum viable carved size
                    yield sig, pos, carved   # yield relative buffer position
                break  # Stop checking other magic patterns for this sig


def carve_file(
    source_path: Path,
    show_progress: bool = True,
) -> List[CarvedFile]:
    """
    Perform file carving on a single source file (e.g., a disk image or raw dump).

    Reads the file in overlapping chunks to avoid missing signatures that
    span chunk boundaries, then scans each chunk for all known file signatures.

    Args:
        source_path: Path to the source file to carve.
        show_progress: Whether to display a progress bar.

    Returns:
        List of CarvedFile objects representing recovered files.
    """
    source_path = Path(source_path)
    if not source_path.exists():
        raise FileNotFoundError(f"Source file not found: {source_path}")

    file_size = source_path.stat().st_size
    carved_files: List[CarvedFile] = []
    index = 0
    overlap = 64  # bytes overlapped between chunks to catch boundary signatures

    logger.info("Carving %s (%s)", source_path.name, human_readable_size(file_size))
    progress = ProgressBar(file_size, prefix="Carving ") if show_progress else None

    try:
        with open(source_path, "rb") as fh:
            global_offset = 0
            prev_tail = b""
            prev_tail_size = 0

            while True:
                chunk = fh.read(CHUNK_SIZE)
                if not chunk:
                    break

                buffer = prev_tail + chunk
                chunk_abs_start = global_offset - prev_tail_size

                for sig, rel_offset, data in _scan_buffer(
                    buffer, source_path.name, chunk_abs_start
                ):
                    abs_offset = chunk_abs_start + rel_offset
                    # Deduplicate: skip if we already have a carved file at this offset
                    if not any(cf.offset == abs_offset for cf in carved_files):
                        carved_files.append(CarvedFile(
                            signature=sig,
                            offset=abs_offset,
                            size=len(data),
                            data=data,
                            source=str(source_path),
                            index=index,
                        ))
                        index += 1
                        logger.info(
                            "Carved: %s at offset %d (%s)",
                            sig.name, abs_offset, human_readable_size(len(data))
                        )

                global_offset += len(chunk)
                prev_tail = buffer[-overlap:] if len(buffer) >= overlap else buffer
                prev_tail_size = len(prev_tail)
                if progress:
                    progress.set(global_offset, f"{len(carved_files)} files found")

    except PermissionError:
        logger.error("Permission denied reading source file: %s", source_path)

    logger.info("Carving complete: %d file(s) recovered from %s", len(carved_files), source_path.name)
    return carved_files


def carve_directory(
    target: Path,
    output_dir: Path,
    recursive: bool = True,
    show_progress: bool = True,
) -> List[CarvedFile]:
    """
    Perform file carving on all files within a directory.

    Each file in the directory is treated as a potential binary data source
    and scanned for embedded file signatures. This is useful for locating
    files-within-files (e.g., images embedded in documents, hidden executables).

    Args:
        target: Root directory to scan.
        output_dir: Directory where carved files will be saved.
        recursive: Recurse into subdirectories.
        show_progress: Show progress bar.

    Returns:
        List of all CarvedFile objects found across all source files.
    """
    files = collect_files(target, recursive=recursive)
    all_carved: List[CarvedFile] = []

    if not files:
        logger.warning("No files to carve in: %s", target)
        return all_carved

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    logger.info("Scanning %d file(s) for embedded signatures", len(files))

    for i, source_file in enumerate(files, 1):
        logger.debug("[%d/%d] Scanning: %s", i, len(files), source_file.name)
        try:
            carved = carve_file(source_file, show_progress=show_progress)
            all_carved.extend(carved)
        except (OSError, PermissionError) as exc:
            logger.warning("Skipping %s: %s", source_file.name, exc)

    # Save carved files to disk
    if all_carved:
        save_carved_files(all_carved, output_dir)

    return all_carved


def save_carved_files(carved_files: List[CarvedFile], output_dir: Path) -> None:
    """
    Write all carved file data to the output directory.

    Files are saved as: carved_<index>_<offset>.<extension>
    A manifest CSV is also written summarizing all carved files.

    Args:
        carved_files: List of CarvedFile objects to save.
        output_dir: Destination directory.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    for cf in carved_files:
        filename = f"carved_{cf.index:04d}_offset{cf.offset}.{cf.extension}"
        out_path = output_dir / filename
        try:
            out_path.write_bytes(cf.data)
            cf.saved_path = out_path
            logger.debug("Saved carved file: %s (%s)", filename, cf.size_human)
        except OSError as exc:
            logger.error("Failed to save %s: %s", filename, exc)

    # Write manifest
    manifest_path = output_dir / "carved_manifest.csv"
    try:
        with open(manifest_path, "w", encoding="utf-8") as fh:
            fh.write("index,type,extension,offset,size_bytes,source,saved_as\n")
            for cf in carved_files:
                saved = cf.saved_path.name if cf.saved_path else ""
                fh.write(
                    f"{cf.index},{cf.type_name},{cf.extension},"
                    f"{cf.offset},{cf.size},{cf.source},{saved}\n"
                )
        logger.info("Carved file manifest written to %s", manifest_path)
    except OSError as exc:
        logger.error("Failed to write manifest: %s", exc)


def scan_directory_for_signatures(
    target: Path,
    recursive: bool = True,
) -> List[Dict]:
    """
    Perform a lightweight signature scan on a directory.

    Unlike carve_directory, this reads only the header of each file (first 512
    bytes) and reports what type each file appears to be based on its magic
    bytes. No carving or data extraction is performed.

    Args:
        target: Directory to scan.
        recursive: Recurse into subdirectories.

    Returns:
        List of dicts: path, detected_type, magic_bytes (hex), size_bytes.
    """
    from .utils import safe_file_size, human_readable_size

    files = collect_files(target, recursive=recursive)
    results = []

    for file_path in files:
        try:
            header = file_path.read_bytes()[:512]
        except (OSError, PermissionError):
            header = b""

        sig = get_signature_for_bytes(header)
        size = safe_file_size(file_path)

        try:
            rel_path = str(file_path.relative_to(target if target.is_dir() else target.parent))
        except ValueError:
            rel_path = str(file_path)

        results.append({
            "path":          rel_path,
            "absolute_path": str(file_path.resolve()),
            "detected_type": sig.name if sig else "Unknown",
            "extension":     sig.extension if sig else "",
            "magic_bytes":   header[:8].hex() if header else "",
            "size_bytes":    size,
            "size_human":    human_readable_size(size),
        })

    return results
