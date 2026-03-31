# ForensicHarvester

```
 ███████╗ ██████╗ ██████╗ ███████╗███╗   ██╗███████╗██╗ ██████╗
 ██╔════╝██╔═══██╗██╔══██╗██╔════╝████╗  ██║██╔════╝██║██╔════╝
 █████╗  ██║   ██║██████╔╝█████╗  ██╔██╗ ██║███████╗██║██║
 ██╔══╝  ██║   ██║██╔══██╗██╔══╝  ██║╚██╗██║╚════██║██║██║
 ██║     ╚██████╔╝██║  ██║███████╗██║ ╚████║███████║██║╚██████╗
 ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚══════╝╚═╝ ╚═════╝
     ██╗  ██╗ █████╗ ██████╗ ██╗   ██╗███████╗███████╗████████╗███████╗██████╗
     ██║  ██║██╔══██╗██╔══██╗██║   ██║██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗
     ███████║███████║██████╔╝██║   ██║█████╗  ███████╗   ██║   █████╗  ██████╔╝
     ██╔══██║██╔══██║██╔══██╗╚██╗ ██╔╝██╔══╝  ╚════██║   ██║   ██╔══╝  ██╔══██╗
     ██║  ██║██║  ██║██║  ██║ ╚████╔╝ ███████╗███████║   ██║   ███████╗██║  ██║
     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝╚══════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
```

**Digital Evidence Acquisition & File Carving Tool**

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

A professional command-line digital forensics tool for evidence acquisition, file carving, metadata extraction, and anti-forensics detection. Built for forensic investigators, incident responders, and cybersecurity students who need a reliable, scriptable toolkit for analyzing digital evidence without commercial software dependencies.

---

## Features

| Feature | Description |
|---|---|
| **File Carving** | Scans raw binary data (disk images, forensic dumps) for file signatures (JPEG, PNG, PDF, ZIP, EXE, ELF, SQLite, MP3, MP4, and more) to recover deleted or hidden files |
| **Forensic Hashing** | Computes MD5 and SHA-256 in a single streaming pass — memory-safe for large disk images — with manifest save/load for chain-of-custody verification |
| **Metadata Extraction** | Extracts EXIF data from images (camera make/model, GPS coordinates, capture timestamps), plus filesystem metadata (permissions, owner/group, inode, all three timestamps) |
| **Anti-Forensics Detection** | Detects file extension spoofing by comparing declared extensions against magic byte signatures — flags executables disguised as images with HIGH/MEDIUM confidence ratings |
| **HTML Reports** | Generates professional, dark-themed HTML reports with summary cards, hash manifests, GPS tables, and mismatch alerts — suitable for inclusion in case files |
| **CSV Reports** | Produces machine-readable CSV output for ingestion by SIEM platforms, spreadsheets, or downstream analysis scripts |
| **Hash Verification** | Verifies a directory against a previously saved manifest, reporting MATCH / MISMATCH / MISSING / NEW status per file |
| **Pure-Python Fallbacks** | All core functionality works without libmagic installed; python-magic is an optional enhancement |

---

## Installation

### Prerequisites

- Python 3.8 or higher
- pip

### Quick Start

```bash
# Clone the repository
git clone https://github.com/yourusername/ForensicHarvester.git
cd ForensicHarvester

# Install dependencies
pip install -r requirements.txt

# Optional: install as a package for CLI entry points
pip install -e .
```

### Optional: Enhanced MIME detection

For more accurate file type detection via libmagic:

```bash
# Ubuntu / Debian
sudo apt install libmagic1
pip install python-magic

# macOS (Homebrew)
brew install libmagic
pip install python-magic
```

---

## Usage

ForensicHarvester provides four subcommands: `scan`, `carve`, `hash`, and `report`.

### Full Forensic Scan

Performs all three analysis phases (hashing, metadata extraction, mismatch detection) and generates HTML, CSV, and JSON reports.

```bash
python -m forensic_harvester scan \
    --target ./evidence_dir \
    --output ./case_001_report \
    --investigator "J. Smith" \
    --case-number "CASE-2026-001"
```

**Sample output:**

```
  ────────────────────────────────────────────────────────────
  PHASE 1/3  —  Hash Computation
  ────────────────────────────────────────────────────────────
  Hashing  [████████████████████████████████████████] 100.0%
  ✓  Hashed 42 file(s)

  ────────────────────────────────────────────────────────────
  PHASE 2/3  —  Metadata Extraction
  ────────────────────────────────────────────────────────────
  Metadata [████████████████████████████████████████] 100.0%
  ✓  Extracted metadata from 42 file(s) (18 with EXIF, 3 with GPS)

  ────────────────────────────────────────────────────────────
  PHASE 3/3  —  Anti-Forensics Detection
  ────────────────────────────────────────────────────────────
  Mismatch [████████████████████████████████████████] 100.0%
  ⚠  Found 2 mismatch(es) — 1 HIGH confidence

  ────────────────────────────────────────────────────────────
  SCAN SUMMARY
  ────────────────────────────────────────────────────────────
  Files Scanned           42
  Total Size              128.4 MB
  Hashes Computed         42
  Mismatches Found        2
  High-Risk Flags         1
  Files with EXIF         18
  Files with GPS          3
  Output Directory        ./case_001_report
```

### File Carving

Recover embedded or deleted files from a raw disk image or binary data source:

```bash
# Carve a single disk image
python -m forensic_harvester carve \
    --target ./disk_image.dd \
    --output ./carved_files

# Carve all files in a directory (useful for finding files-within-files)
python -m forensic_harvester carve \
    --target ./suspect_drive \
    --output ./carved_output
```

Recovered files are saved as `carved_0001_offset12345.jpg`, etc., along with a `carved_manifest.csv`.

### Hash Computation

```bash
# SHA-256 hash all files in a directory, save a manifest
python -m forensic_harvester hash \
    --target ./evidence_dir \
    --algorithm sha256 \
    --output ./hashes

# Compute both MD5 and SHA-256 in a single pass
python -m forensic_harvester hash \
    --target ./evidence_dir \
    --algorithm dual

# Verify files against a previously saved manifest
python -m forensic_harvester hash \
    --target ./evidence_dir \
    --verify ./hashes/hash_manifest.json
```

**Sample hash output:**

```
  ✓      2.3 KB  e3b0c44298fc1c14…  documents/contract.pdf
  ✓     84.1 KB  a9993e364706816a…  images/scene_photo.jpg
  ✗          0B  ERROR               locked_file.bin
```

### Report Generation

Re-generate reports from a previously saved scan JSON without re-scanning:

```bash
python -m forensic_harvester report \
    --input ./case_001_report/scan_results.json \
    --output ./refreshed_reports \
    --format html
```

### Global Options

```bash
python -m forensic_harvester --help        # Show all commands
python -m forensic_harvester scan --help   # Detailed help for scan
python -m forensic_harvester --verbose scan ...   # Enable debug logging
python -m forensic_harvester --log-file ./fh.log scan ...  # Log to file
```

---

## How It Works

### File Carving

File carving reconstructs files from raw binary data without relying on filesystem metadata. ForensicHarvester reads a source file in configurable chunks (default: 8 MB), scanning each chunk for known **file signatures** — magic byte sequences that identify file types. When a signature is found, the tool carves forward from that offset up to an optional footer marker (e.g., `\xFF\xD9` for JPEG) or a configured maximum size.

**Supported signatures:**

| Type | Magic Bytes | Footer |
|---|---|---|
| JPEG | `FF D8 FF E0/E1` | `FF D9` |
| PNG | `89 50 4E 47 0D 0A 1A 0A` | `IEND` chunk |
| PDF | `25 50 44 46` (%PDF) | `%%EOF` |
| ZIP / DOCX / XLSX | `50 4B 03 04` (PK..) | Central directory |
| Windows PE (EXE/DLL) | `4D 5A` (MZ) | — |
| ELF (Linux binary) | `7F 45 4C 46` | — |
| SQLite | `53 51 4C 69 74 65` | — |
| MP3 | `FF FB` / `ID3` | — |
| MP4 | `66 74 79 70` (ftyp) | — |
| GIF | `47 49 46 38` (GIF8) | `00 3B` |
| RAR | `52 61 72 21 1A 07` | — |
| 7-Zip | `37 7A BC AF 27 1C` | — |

### Forensic Hashing

ForensicHarvester reads each file in a streaming loop, updating both a **MD5** and **SHA-256** hasher simultaneously. This avoids reading large disk images twice. The resulting digests serve as tamper-evident fingerprints for chain-of-custody documentation.

### EXIF Extraction

Image files (JPEG, TIFF, PNG) may contain **EXIF metadata** embedded by the capturing device. ForensicHarvester uses Pillow to decode all EXIF IFD entries, including:

- **GPS IFD** → converted to decimal latitude/longitude coordinates
- **DateTimeOriginal** / **DateTimeDigitized** → precise capture timestamps
- **Make** / **Model** → camera or device manufacturer information
- **Software** → processing software (may reveal editing tools)

GPS coordinates embedded in images can tie a device to a physical location and timestamp, making them highly relevant evidence.

### Anti-Forensics Detection (Extension Mismatch)

A common evasion technique is to rename a malicious file (e.g., an executable) with an innocent extension (`.jpg`, `.txt`) to bypass file-type filters. ForensicHarvester detects this by:

1. Reading the first 512 bytes of each file
2. Matching against all known magic byte patterns
3. Comparing the detected type against the declared extension
4. Assigning a **confidence level** (HIGH / MEDIUM / LOW) based on how different the categories are

An EXE masquerading as a JPG is a **HIGH** confidence flag. A ZIP file named `.docx` is **not flagged** because DOCX uses the ZIP container format by design.

---

## Use Cases

**Incident Response**
- Rapidly hash an entire evidence directory upon acquisition to establish a tamper-evident baseline
- Detect anti-forensics techniques used by an attacker to hide malicious files

**Evidence Preservation**
- Generate chain-of-custody hash manifests before and after evidence handling
- Verify that evidence files have not been modified between collection and analysis

**Anti-Forensics Detection**
- Identify files that have been renamed to disguise their true type
- Flag executables hidden inside image directories or document folders

**File Recovery**
- Carve deleted or orphaned files from raw disk images or memory dumps
- Recover photos, PDFs, and archives even when filesystem structures are corrupted

**EXIF & GPS Intelligence**
- Extract camera metadata and GPS coordinates from image evidence
- Build a geotemporal timeline of device activity from EXIF timestamps

---

## Forensic Concepts

### Chain of Custody

Chain of custody is the documented record of who collected, handled, and transferred evidence, and when. In digital forensics, **cryptographic hashes** serve as the foundation of chain of custody: a hash computed immediately upon evidence acquisition creates a fingerprint that can be recomputed at any point to verify that the data has not been altered. ForensicHarvester's `hash` subcommand and manifest system directly support this workflow.

### File Carving

Traditional file recovery relies on filesystem structures (directory entries, FAT/inode tables) to locate files. When those structures are deleted or corrupted, **file carving** bypasses the filesystem entirely, scanning raw byte streams for known file header patterns. This allows recovery of deleted files long after directory entries have been overwritten — a critical capability in data recovery and deleted-evidence investigation.

### Hash Verification

**MD5** (128-bit) and **SHA-256** (256-bit) are the two most widely used hash algorithms in digital forensics. MD5 is fast and widely supported in legacy tooling; SHA-256 is considered cryptographically stronger and is preferred for new workflows. ForensicHarvester computes both in one pass. A file is considered **unaltered** only if its newly computed hash matches the value recorded in the original manifest.

### Magic Bytes

Every binary file format begins with a characteristic sequence of bytes that identifies its type — these are called **magic bytes** or **file signatures**. Operating systems and security tools use these signatures (not file extensions) to determine a file's true type. The Linux `file` command and Windows file-type sniffing both rely on magic bytes. File extension spoofing exploits the gap between the visible extension and the actual magic bytes.

---

## Project Structure

```
ForensicHarvester/
├── forensic_harvester/
│   ├── __init__.py              # Public API exports
│   ├── __main__.py              # python -m forensic_harvester entry point
│   ├── main.py                  # CLI (argparse subcommands)
│   ├── file_carver.py           # Magic byte scanning + file carving engine
│   ├── hash_engine.py           # MD5/SHA-256 streaming hashes + verification
│   ├── metadata_extractor.py    # EXIF, filesystem metadata, GPS decoding
│   ├── mismatch_detector.py     # Extension vs. magic byte comparison
│   ├── report_generator.py      # HTML (Jinja2) + CSV report generation
│   └── utils.py                 # Logging, color output, progress bars, constants
├── tests/
│   ├── test_hash_engine.py      # Hash correctness + manifest verification
│   ├── test_file_carver.py      # Signature detection + carving integration
│   └── test_mismatch_detector.py # Mismatch detection accuracy
├── sample_data/
│   └── README.md                # How to generate test data
├── requirements.txt
├── setup.py
├── LICENSE
└── README.md
```

---

## Running Tests

```bash
# Run all tests
python -m unittest discover tests -v

# Run individual test modules
python -m unittest tests.test_hash_engine -v
python -m unittest tests.test_file_carver -v
python -m unittest tests.test_mismatch_detector -v

# With pytest (if installed)
pytest tests/ -v
```

---

## Contributing

Contributions are welcome. Here's how to get started:

1. **Fork** the repository and clone your fork
2. **Create a feature branch**: `git checkout -b feature/your-feature-name`
3. **Make your changes** — include docstrings, type hints, and tests
4. **Run the test suite**: `python -m unittest discover tests -v`
5. **Open a pull request** with a clear description of what you changed and why

### Contribution Ideas

- Add more file signatures (HEIC, WebP, PST, SQLite WAL, etc.)
- Add NTFS/FAT filesystem awareness for more targeted carving
- Implement timeline generation from EXIF timestamps across a directory
- Add YARA rule integration for signature-based content scanning
- Build a TUI interface using `rich` or `textual`

---

## Disclaimer

ForensicHarvester is designed for **authorized forensic investigations, academic research, and educational purposes only**. Always obtain proper authorization before analyzing any system or data. The authors are not responsible for misuse.

---

## License

This project is licensed under the [MIT License](LICENSE).

---

*Built with Python 3 · Pillow · Jinja2 · No commercial dependencies required*
