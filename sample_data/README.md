# Sample Data for ForensicHarvester

This directory is where you can place sample files to test and demonstrate ForensicHarvester's capabilities.

## Why No Sample Files Are Included

Real forensic evidence files (disk images, executable samples, malicious files) should **not** be committed to a public repository. Instead, generate your own test data using the scripts below.

---

## Generating Test Data

### Option 1: Python Script (Cross-platform)

Save and run this script from the project root to create a realistic set of test files:

```python
#!/usr/bin/env python3
"""
generate_test_data.py
Creates sample files for ForensicHarvester demonstration.
Run from project root: python generate_test_data.py
"""

import os
import struct
from pathlib import Path

OUT = Path("sample_data/test_files")
OUT.mkdir(parents=True, exist_ok=True)

# ── Legitimate files ────────────────────────────────────────────────────
# Minimal JPEG (SOI + APP0 marker + EOI)
jpeg_data = (
    b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    + b"\xff\xd9"
)
(OUT / "photo_001.jpg").write_bytes(jpeg_data)
print("Created: photo_001.jpg")

# Minimal PNG (signature + IHDR + IDAT + IEND)
import zlib
png_data = (
    b"\x89PNG\r\n\x1a\n"                          # PNG signature
    + b"\x00\x00\x00\rIHDR"                        # IHDR chunk
    + struct.pack(">II", 1, 1)                      # 1x1 pixel
    + b"\x08\x02\x00\x00\x00"                       # 8-bit RGB
    + struct.pack(">I", zlib.crc32(b"IHDR" + struct.pack(">II", 1, 1) + b"\x08\x02\x00\x00\x00") & 0xffffffff)
    + b"\x00\x00\x00\x0cIDAT"
    + zlib.compress(b"\x00\xff\x00\x00")            # 1 pixel: red
    + struct.pack(">I", 0)
    + b"\x00\x00\x00\x00IEND"
    + struct.pack(">I", zlib.crc32(b"IEND") & 0xffffffff)
)
(OUT / "icon.png").write_bytes(png_data)
print("Created: icon.png")

# Minimal PDF
pdf_data = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
(OUT / "document.pdf").write_bytes(pdf_data)
print("Created: document.pdf")

# ZIP archive (local file header only — minimal)
zip_data = (
    b"PK\x03\x04"                     # Local file header signature
    + b"\x14\x00\x00\x00\x00\x00"     # Version, flags, compression
    + b"\x00\x00\x00\x00"             # Last mod time/date
    + b"\x00\x00\x00\x00"             # CRC-32 (zero for empty)
    + b"\x00\x00\x00\x00"             # Compressed size
    + b"\x00\x00\x00\x00"             # Uncompressed size
    + b"\x08\x00\x00\x00"             # Filename length = 8
    + b"test.txt"                     # Filename
    + b"PK\x05\x06" + b"\x00" * 18   # End of central directory
)
(OUT / "archive.zip").write_bytes(zip_data)
print("Created: archive.zip")

# Plain text (forensic notes)
(OUT / "notes.txt").write_text(
    "Forensic Notes\n"
    "===============\n"
    "Case: DEMO-2026-001\n"
    "Date: 2026-03-31\n"
    "Investigator: ForensicHarvester Demo\n"
    "\nFiles collected from suspect workstation.\n"
)
print("Created: notes.txt")

# SQLite database header
sqlite_data = b"SQLite format 3\x00" + b"\x10\x00" + b"\x01\x01" + b"\x00" * 96
(OUT / "evidence.db").write_bytes(sqlite_data)
print("Created: evidence.db (SQLite header)")

# ── Anti-forensics samples ───────────────────────────────────────────────
# EXE disguised as JPEG — should trigger HIGH confidence mismatch
exe_as_jpg = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 200
(OUT / "suspicious_photo.jpg").write_bytes(exe_as_jpg)
print("Created: suspicious_photo.jpg  <-- EXE magic bytes in .jpg file (MISMATCH)")

# PDF disguised as PNG
pdf_as_png = b"%PDF-1.7\nfake pdf content\n%%EOF\n"
(OUT / "fake_image.png").write_bytes(pdf_as_png)
print("Created: fake_image.png  <-- PDF magic bytes in .png file (MISMATCH)")

print("\nDone! Test files created in:", OUT)
print("\nRun a demo scan with:")
print(f"  python -m forensic_harvester scan --target {OUT} --output ./demo_report")
```

### Option 2: Using Linux/macOS Built-in Tools

```bash
# Create a small file to embed within (simulates a "disk image")
dd if=/dev/urandom of=sample_data/random_blob.bin bs=1024 count=64

# Append a JPEG signature
printf '\xff\xd8\xff\xe0' >> sample_data/random_blob.bin
printf 'This is embedded JPEG data\xff\xd9' >> sample_data/random_blob.bin

# Carve it
python -m forensic_harvester carve --target sample_data/random_blob.bin --output sample_data/carved
```

---

## What the Demo Shows

After running `generate_test_data.py`, a scan of `sample_data/test_files/` will demonstrate:

| Feature | Demonstrated By |
|---|---|
| MD5 + SHA-256 hashing | All 7 files |
| EXIF extraction (no data) | `photo_001.jpg`, `icon.png` |
| Extension mismatch (HIGH) | `suspicious_photo.jpg` — EXE magic |
| Extension mismatch (HIGH) | `fake_image.png` — PDF magic |
| No mismatch | `document.pdf`, `archive.zip`, `notes.txt`, `evidence.db` |
| HTML report | `demo_report/forensic_report.html` |
| CSV report | `demo_report/forensic_report.csv` |

---

## Testing with a Real Disk Image

ForensicHarvester can carve from any raw binary file, including disk images created with standard forensic tools:

```bash
# Create a forensic image with dd (Linux/macOS)
sudo dd if=/dev/sdb of=evidence_drive.dd bs=4M status=progress

# Create an image with dc3dd (forensic dd with built-in hashing)
dc3dd if=/dev/sdb of=evidence_drive.dd hash=sha256 log=acquisition.log

# Carve the image
python -m forensic_harvester carve --target evidence_drive.dd --output carved_output/
```

> **Note:** Always work on forensic copies, never on original evidence media.
