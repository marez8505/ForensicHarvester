"""
ForensicHarvester
=================
Digital Evidence Acquisition & File Carving Tool for forensic investigators.

Modules
-------
- hash_engine        : MD5 / SHA-256 hashing and manifest verification
- file_carver        : Magic byte scanning and file signature carving
- metadata_extractor : EXIF, timestamps, and filesystem metadata extraction
- mismatch_detector  : Extension vs. magic byte anti-forensics detection
- report_generator   : HTML and CSV forensic evidence reports
- utils              : Shared utilities, logging, color output, progress bars
- main               : CLI entry point (argparse subcommands)
"""

__version__ = "1.0.0"
__author__  = "ForensicHarvester Contributors"
__license__ = "MIT"

from .hash_engine        import compute_hash, compute_dual_hash, hash_directory_dual
from .file_carver        import get_signature_for_bytes, FILE_SIGNATURES
from .metadata_extractor import extract_metadata, extract_metadata_batch
from .mismatch_detector  import inspect_file, scan_directory_for_mismatches
from .report_generator   import ScanResults, generate_all_reports

__all__ = [
    "compute_hash",
    "compute_dual_hash",
    "hash_directory_dual",
    "get_signature_for_bytes",
    "FILE_SIGNATURES",
    "extract_metadata",
    "extract_metadata_batch",
    "inspect_file",
    "scan_directory_for_mismatches",
    "ScanResults",
    "generate_all_reports",
]
