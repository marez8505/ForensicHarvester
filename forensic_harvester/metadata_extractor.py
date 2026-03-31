"""
ForensicHarvester - metadata_extractor.py
File metadata and EXIF data extraction for forensic analysis.

Extracts filesystem metadata (timestamps, permissions, owner/group) and
embedded metadata (EXIF from JPEG/TIFF) from files in an evidence directory.
EXIF data can reveal camera make/model, GPS coordinates, creation timestamps,
and software used — all valuable for forensic timelines.
"""

import logging
import os
import stat
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .utils import (
    collect_files,
    format_timestamp,
    human_readable_size,
    iso_timestamp,
    safe_file_size,
)

logger = logging.getLogger("forensic_harvester.metadata_extractor")


# ─── EXIF Support Detection ────────────────────────────────────────────────────

try:
    from PIL import Image
    from PIL.ExifTags import TAGS, GPSTAGS
    _PIL_AVAILABLE = True
    logger.debug("Pillow available — EXIF extraction enabled")
except ImportError:
    _PIL_AVAILABLE = False
    logger.warning("Pillow not installed — EXIF extraction disabled (install with: pip install Pillow)")


# ─── Filesystem Metadata ───────────────────────────────────────────────────────

def _safe_get_owner(st: os.stat_result) -> str:
    """Return file owner name or UID string, depending on platform availability."""
    try:
        import pwd
        return pwd.getpwuid(st.st_uid).pw_name
    except (ImportError, KeyError):
        return str(st.st_uid)


def _safe_get_group(st: os.stat_result) -> str:
    """Return file group name or GID string, depending on platform availability."""
    try:
        import grp
        return grp.getgrgid(st.st_gid).gr_name
    except (ImportError, KeyError):
        return str(st.st_gid)


def _permission_string(mode: int) -> str:
    """
    Convert a stat mode integer to a Unix-style permission string (e.g., '-rwxr-xr-x').

    Args:
        mode: File mode from os.stat().st_mode.

    Returns:
        10-character permission string.
    """
    file_type = (
        "d" if stat.S_ISDIR(mode) else
        "l" if stat.S_ISLNK(mode) else
        "-"
    )
    bits = [
        ("r" if mode & stat.S_IRUSR else "-"),
        ("w" if mode & stat.S_IWUSR else "-"),
        ("x" if mode & stat.S_IXUSR else "-"),
        ("r" if mode & stat.S_IRGRP else "-"),
        ("w" if mode & stat.S_IWGRP else "-"),
        ("x" if mode & stat.S_IXGRP else "-"),
        ("r" if mode & stat.S_IROTH else "-"),
        ("w" if mode & stat.S_IWOTH else "-"),
        ("x" if mode & stat.S_IXOTH else "-"),
    ]
    return file_type + "".join(bits)


def extract_filesystem_metadata(file_path: Path) -> Dict[str, Any]:
    """
    Extract filesystem-level metadata for a file.

    Retrieves timestamps (created, modified, accessed), permissions, owner,
    group, inode number, and hard link count from the filesystem.

    Args:
        file_path: Path to the file.

    Returns:
        Dict with keys:
            - size_bytes, size_human
            - created, modified, accessed (ISO timestamps)
            - created_ts, modified_ts, accessed_ts (Unix timestamps)
            - permissions (e.g., '-rw-r--r--')
            - permissions_octal (e.g., '644')
            - owner, group
            - inode, hard_links
            - is_symlink, is_hidden
    """
    file_path = Path(file_path)

    try:
        st = file_path.stat()
    except (OSError, PermissionError) as exc:
        logger.warning("Could not stat %s: %s", file_path, exc)
        return {"error": str(exc)}

    # On Windows, ctime is creation time; on POSIX it's last metadata change
    created_ts  = st.st_ctime
    modified_ts = st.st_mtime
    accessed_ts = st.st_atime

    # Birth time (true creation) available on some POSIX systems
    birth_ts: Optional[float] = None
    if hasattr(st, "st_birthtime"):
        birth_ts = st.st_birthtime

    permissions = _permission_string(st.st_mode)
    octal = oct(stat.S_IMODE(st.st_mode))[2:]

    return {
        "size_bytes":       st.st_size,
        "size_human":       human_readable_size(st.st_size),
        "created":          iso_timestamp(created_ts),
        "created_ts":       created_ts,
        "modified":         iso_timestamp(modified_ts),
        "modified_ts":      modified_ts,
        "accessed":         iso_timestamp(accessed_ts),
        "accessed_ts":      accessed_ts,
        "birth_time":       iso_timestamp(birth_ts) if birth_ts else None,
        "permissions":      permissions,
        "permissions_octal": octal,
        "owner":            _safe_get_owner(st),
        "group":            _safe_get_group(st),
        "inode":            st.st_ino,
        "hard_links":       st.st_nlink,
        "device":           st.st_dev,
        "is_symlink":       file_path.is_symlink(),
        "is_hidden":        file_path.name.startswith("."),
    }


# ─── EXIF Extraction ────────────────────────────────────────────────────────────

def _decode_gps_coord(value: Any) -> Optional[float]:
    """
    Convert raw EXIF GPS IFD value to decimal degrees.

    EXIF stores GPS coordinates as a tuple of three rational numbers
    (degrees, minutes, seconds).

    Args:
        value: EXIF GPS coordinate value (tuple of IFDRational or tuples).

    Returns:
        Decimal degrees float, or None on error.
    """
    try:
        d = float(value[0])
        m = float(value[1])
        s = float(value[2])
        return d + (m / 60.0) + (s / 3600.0)
    except (TypeError, IndexError, ZeroDivisionError, ValueError):
        return None


def extract_gps_info(gps_ifd: Dict) -> Dict[str, Any]:
    """
    Parse GPS IFD data from EXIF into human-readable coordinates.

    Args:
        gps_ifd: GPS IFD dict from Pillow ExifData.

    Returns:
        Dict with latitude, longitude, altitude, and timestamp if available.
    """
    gps: Dict[str, Any] = {}

    lat_val = gps_ifd.get("GPSLatitude")
    lat_ref = gps_ifd.get("GPSLatitudeRef", "N")
    lon_val = gps_ifd.get("GPSLongitude")
    lon_ref = gps_ifd.get("GPSLongitudeRef", "E")

    if lat_val and lon_val:
        lat = _decode_gps_coord(lat_val)
        lon = _decode_gps_coord(lon_val)
        if lat is not None and lon is not None:
            if lat_ref == "S":
                lat = -lat
            if lon_ref == "W":
                lon = -lon
            gps["latitude"]  = round(lat, 7)
            gps["longitude"] = round(lon, 7)
            gps["coordinates"] = f"{lat:.6f}, {lon:.6f}"

    alt_val = gps_ifd.get("GPSAltitude")
    alt_ref = gps_ifd.get("GPSAltitudeRef", 0)
    if alt_val is not None:
        try:
            alt = float(alt_val)
            if alt_ref == 1:
                alt = -alt
            gps["altitude_meters"] = round(alt, 2)
        except (TypeError, ValueError):
            pass

    ts_date = gps_ifd.get("GPSDateStamp", "")
    ts_time = gps_ifd.get("GPSTimeStamp")
    if ts_date:
        try:
            time_str = ""
            if ts_time:
                h, m, s = [float(x) for x in ts_time]
                time_str = f" {int(h):02d}:{int(m):02d}:{int(s):02d}"
            gps["gps_timestamp"] = ts_date.replace(":", "-") + time_str + " UTC"
        except (TypeError, ValueError):
            gps["gps_timestamp"] = ts_date

    return gps


def extract_exif(file_path: Path) -> Dict[str, Any]:
    """
    Extract EXIF metadata from a JPEG, TIFF, PNG, or other Pillow-supported image.

    Returns all available EXIF tags, parsed GPS coordinates, and image dimensions.

    Args:
        file_path: Path to the image file.

    Returns:
        Dict of EXIF data, or {'error': reason, 'available': False} if unsupported.
    """
    if not _PIL_AVAILABLE:
        return {"available": False, "error": "Pillow not installed"}

    file_path = Path(file_path)
    result: Dict[str, Any] = {"available": True, "tags": {}, "gps": {}}

    try:
        with Image.open(file_path) as img:
            result["format"]     = img.format or "Unknown"
            result["mode"]       = img.mode
            result["width"]      = img.width
            result["height"]     = img.height
            result["dimensions"] = f"{img.width} × {img.height}"

            # Try _getexif() for JPEG compatibility
            exif_data = None
            if hasattr(img, "_getexif"):
                try:
                    raw = img._getexif()
                    if raw:
                        exif_data = {TAGS.get(k, str(k)): v for k, v in raw.items()}
                except Exception:
                    pass

            # Fallback: use getexif() (Pillow ≥ 6.0)
            if exif_data is None:
                try:
                    raw_exif = img.getexif()
                    if raw_exif:
                        exif_data = {TAGS.get(k, str(k)): v for k, v in raw_exif.items()}
                except Exception:
                    pass

            if exif_data:
                # Serialize values to strings for JSON safety
                for tag, value in exif_data.items():
                    if tag == "GPSInfo":
                        try:
                            gps_ifd = {GPSTAGS.get(k, k): v for k, v in value.items()}
                            result["gps"] = extract_gps_info(gps_ifd)
                        except (AttributeError, TypeError):
                            pass
                    else:
                        try:
                            # Convert IFDRational and bytes for JSON safety
                            if isinstance(value, bytes):
                                result["tags"][tag] = value.hex()
                            elif hasattr(value, "numerator"):
                                result["tags"][tag] = float(value)
                            elif isinstance(value, tuple) and len(value) <= 6:
                                result["tags"][tag] = str(value)
                            else:
                                result["tags"][tag] = str(value)[:512]
                        except Exception:
                            result["tags"][tag] = "<unserializable>"

                # Flag interesting forensic tags
                result["has_gps"]       = bool(result.get("gps"))
                result["camera_make"]   = exif_data.get("Make", "")
                result["camera_model"]  = exif_data.get("Model", "")
                result["software"]      = exif_data.get("Software", "")
                result["datetime_orig"] = exif_data.get("DateTimeOriginal", "")
                result["datetime_dig"]  = exif_data.get("DateTimeDigitized", "")
            else:
                result["tags"] = {}
                result["note"] = "No EXIF data embedded in this image"

    except Exception as exc:
        logger.debug("Could not extract EXIF from %s: %s", file_path.name, exc)
        result["available"] = False
        result["error"] = str(exc)

    return result


# ─── Full Metadata Extraction ──────────────────────────────────────────────────

# Image extensions that may contain EXIF
_EXIF_EXTENSIONS = {".jpg", ".jpeg", ".tiff", ".tif", ".png", ".heic", ".heif", ".webp"}


def extract_metadata(file_path: Path) -> Dict[str, Any]:
    """
    Extract complete forensic metadata for a single file.

    Combines filesystem metadata with EXIF data (if the file is an image)
    into a single unified record.

    Args:
        file_path: Path to the file.

    Returns:
        Dict containing:
            - filename, extension, path, absolute_path
            - filesystem metadata (timestamps, permissions, owner, etc.)
            - exif (dict, only populated for image files)
    """
    file_path = Path(file_path)
    ext = file_path.suffix.lower()

    try:
        rel_parts = file_path.parts
        rel_path  = str(file_path)
    except Exception:
        rel_path = str(file_path)

    record: Dict[str, Any] = {
        "filename":      file_path.name,
        "extension":     ext.lstrip("."),
        "path":          rel_path,
        "absolute_path": str(file_path.resolve()),
    }

    # Filesystem metadata
    fs_meta = extract_filesystem_metadata(file_path)
    record.update(fs_meta)

    # EXIF for images
    if ext in _EXIF_EXTENSIONS:
        record["exif"] = extract_exif(file_path)
    else:
        record["exif"] = {"available": False, "reason": "Not an image file"}

    return record


def extract_metadata_batch(
    target: Path,
    recursive: bool = True,
    show_progress: bool = True,
) -> List[Dict[str, Any]]:
    """
    Extract metadata for all files in a target directory.

    Args:
        target: Root directory or single file.
        recursive: Recurse into subdirectories.
        show_progress: Display progress bar.

    Returns:
        List of metadata dicts, one per file.
    """
    from .utils import ProgressBar

    files = collect_files(target, recursive=recursive)
    results: List[Dict[str, Any]] = []

    if not files:
        logger.warning("No files found in: %s", target)
        return results

    logger.info("Extracting metadata from %d file(s)", len(files))
    progress = ProgressBar(len(files), prefix="Metadata ") if show_progress else None

    for file_path in files:
        try:
            meta = extract_metadata(file_path)
        except Exception as exc:
            logger.error("Unexpected error extracting metadata from %s: %s", file_path, exc)
            meta = {
                "filename":      file_path.name,
                "absolute_path": str(file_path.resolve()),
                "error":         str(exc),
            }

        try:
            meta["path"] = str(file_path.relative_to(target if target.is_dir() else target.parent))
        except ValueError:
            pass

        results.append(meta)
        if progress:
            progress.update(label=file_path.name[:30])

    exif_count = sum(1 for r in results if r.get("exif", {}).get("available"))
    gps_count  = sum(1 for r in results if r.get("exif", {}).get("has_gps"))
    logger.info(
        "Metadata extraction complete: %d files, %d with EXIF, %d with GPS",
        len(results), exif_count, gps_count,
    )
    return results
