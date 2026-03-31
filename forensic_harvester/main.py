"""
ForensicHarvester - main.py
Command-line interface entry point.

Provides four subcommands:
  scan   - Full forensic analysis of a directory (hash + metadata + mismatch detection)
  carve  - File carving to recover embedded/deleted files from raw data
  hash   - Standalone hash computation and verification
  report - Generate reports from previously saved scan results

Usage:
    python -m forensic_harvester [subcommand] [options]
    python -m forensic_harvester --help
"""

import argparse
import json
import logging
import sys
from pathlib import Path

from . import __version__
from .utils import (
    Colors,
    VERSION,
    colorize,
    print_banner,
    print_error,
    print_info,
    print_section,
    print_status,
    print_success,
    print_warning,
    setup_logging,
    ensure_output_dir,
    human_readable_size,
)


# ─── CLI Parser ─────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    """Construct the main argument parser with all subcommands."""
    parser = argparse.ArgumentParser(
        prog="forensic_harvester",
        description=(
            "ForensicHarvester — Digital Evidence Acquisition & File Carving Tool\n"
            "A professional CLI tool for forensic investigators.\n\n"
            "Subcommands:\n"
            "  scan    Full forensic scan (hash + metadata + mismatch detection)\n"
            "  carve   File carving to recover embedded/deleted files\n"
            "  hash    Compute and verify cryptographic hashes\n"
            "  report  Generate reports from saved scan results"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="For detailed help on a subcommand: forensic_harvester <subcommand> --help",
    )
    parser.add_argument(
        "--version", "-V",
        action="version",
        version=f"ForensicHarvester {VERSION}",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose/debug logging output",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Suppress the ASCII art banner",
    )
    parser.add_argument(
        "--log-file",
        metavar="PATH",
        help="Write log output to a file",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="<command>")
    subparsers.required = True

    # ── scan subcommand ──────────────────────────────────────────────────────
    scan_p = subparsers.add_parser(
        "scan",
        help="Full forensic analysis of a directory",
        description=(
            "Perform a complete forensic scan: compute MD5+SHA-256 hashes, extract\n"
            "file metadata and EXIF, detect extension mismatches, and generate reports."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan_p.add_argument("--target",  "-t", required=True, metavar="PATH",
                        help="Target directory or file to scan")
    scan_p.add_argument("--output",  "-o", required=True, metavar="DIR",
                        help="Output directory for reports and results")
    scan_p.add_argument("--no-recursive", action="store_true",
                        help="Do not recurse into subdirectories")
    scan_p.add_argument("--investigator", metavar="NAME", default="",
                        help="Investigator name to include in the report")
    scan_p.add_argument("--case-number",  metavar="CASE", default="",
                        help="Case number to include in the report")
    scan_p.add_argument("--format", choices=["all", "html", "csv", "json"],
                        default="all", help="Report format (default: all)")
    scan_p.add_argument("--no-progress", action="store_true",
                        help="Disable progress bars")
    scan_p.add_argument("--mismatches-only", action="store_true",
                        help="In mismatch scan, report only flagged files")

    # ── carve subcommand ─────────────────────────────────────────────────────
    carve_p = subparsers.add_parser(
        "carve",
        help="File carving — recover embedded/deleted files from raw data",
        description=(
            "Scan raw binary data (disk images, forensic dumps, or directories)\n"
            "for file signatures and carve out recoverable files."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    carve_p.add_argument("--target",  "-t", required=True, metavar="PATH",
                         help="Source file (disk image/dump) or directory to carve")
    carve_p.add_argument("--output",  "-o", required=True, metavar="DIR",
                         help="Output directory for carved files")
    carve_p.add_argument("--no-recursive", action="store_true",
                         help="Do not recurse into subdirectories (directory mode only)")
    carve_p.add_argument("--no-progress", action="store_true",
                         help="Disable progress bars")

    # ── hash subcommand ──────────────────────────────────────────────────────
    hash_p = subparsers.add_parser(
        "hash",
        help="Compute or verify cryptographic hashes",
        description=(
            "Compute MD5, SHA-1, SHA-256, or SHA-512 hashes for files.\n"
            "Supports batch hashing and manifest-based verification."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    hash_p.add_argument("--target",    "-t", required=True, metavar="PATH",
                        help="File or directory to hash")
    hash_p.add_argument("--algorithm", "-a",
                        choices=["md5", "sha1", "sha256", "sha512", "dual"],
                        default="sha256",
                        help="Hash algorithm ('dual' computes MD5+SHA-256 together, default: sha256)")
    hash_p.add_argument("--output",    "-o", metavar="DIR",
                        help="Save hash manifest to this directory")
    hash_p.add_argument("--verify",    metavar="MANIFEST",
                        help="Verify files against a previously saved manifest JSON")
    hash_p.add_argument("--no-recursive", action="store_true",
                        help="Do not recurse into subdirectories")
    hash_p.add_argument("--no-progress", action="store_true",
                        help="Disable progress bars")

    # ── report subcommand ────────────────────────────────────────────────────
    report_p = subparsers.add_parser(
        "report",
        help="Generate HTML/CSV reports from saved scan results",
        description=(
            "Read a scan_results.json produced by the 'scan' command and\n"
            "regenerate HTML and/or CSV reports."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    report_p.add_argument("--input",  "-i", required=True, metavar="JSON",
                          help="Path to scan_results.json from a previous scan")
    report_p.add_argument("--output", "-o", required=True, metavar="DIR",
                          help="Output directory for generated reports")
    report_p.add_argument("--format", choices=["all", "html", "csv"],
                          default="all", help="Report format (default: all)")

    return parser


# ─── Subcommand Handlers ────────────────────────────────────────────────────────

def cmd_scan(args: argparse.Namespace) -> int:
    """Execute the 'scan' subcommand: full forensic directory analysis."""
    from .hash_engine import hash_directory_dual
    from .metadata_extractor import extract_metadata_batch
    from .mismatch_detector import scan_directory_for_mismatches
    from .report_generator import ScanResults, generate_all_reports, generate_html_report, generate_csv_report

    target     = Path(args.target).resolve()
    output_dir = ensure_output_dir(Path(args.output))
    recursive  = not args.no_recursive
    progress   = not args.no_progress

    if not target.exists():
        print_error(f"Target path does not exist: {target}")
        return 1

    print_section("FORENSIC SCAN")
    print_status("Target",     str(target))
    print_status("Output",     str(output_dir))
    print_status("Recursive",  str(recursive))
    print_status("Investigator", args.investigator or "(not specified)")
    print_status("Case #",     args.case_number or "(not specified)")

    results = ScanResults(
        target=str(target),
        investigator=args.investigator,
        case_number=args.case_number,
    )

    # Phase 1: Dual-hash all files
    print_section("PHASE 1/3  —  Hash Computation")
    try:
        hash_results = hash_directory_dual(target, recursive=recursive, show_progress=progress)
        results.add_hash_results(hash_results)
        print_success(f"Hashed {len(hash_results)} file(s)")
    except Exception as exc:
        print_error(f"Hash phase failed: {exc}")
        logging.getLogger("forensic_harvester").exception("Hash error")

    # Phase 2: Metadata & EXIF extraction
    print_section("PHASE 2/3  —  Metadata Extraction")
    try:
        meta_results = extract_metadata_batch(target, recursive=recursive, show_progress=progress)
        results.add_metadata_results(meta_results)
        exif_c = sum(1 for m in meta_results if m.get("exif", {}).get("available"))
        gps_c  = sum(1 for m in meta_results if m.get("exif", {}).get("has_gps"))
        print_success(f"Extracted metadata from {len(meta_results)} file(s) "
                      f"({exif_c} with EXIF, {gps_c} with GPS)")
    except Exception as exc:
        print_error(f"Metadata phase failed: {exc}")
        logging.getLogger("forensic_harvester").exception("Metadata error")

    # Phase 3: Mismatch detection
    print_section("PHASE 3/3  —  Anti-Forensics Detection")
    try:
        mismatch_results = scan_directory_for_mismatches(
            target, recursive=recursive,
            mismatches_only=args.mismatches_only,
            show_progress=progress,
        )
        results.add_mismatch_results(mismatch_results)
        mismatch_c = sum(1 for m in mismatch_results if (m.is_mismatch if hasattr(m, 'is_mismatch') else m.get('is_mismatch')))
        high_c     = sum(1 for m in mismatch_results if (m.is_mismatch if hasattr(m, 'is_mismatch') else m.get('is_mismatch')) and (m.confidence if hasattr(m, 'confidence') else m.get('confidence')) == "HIGH")
        if mismatch_c:
            print_warning(f"Found {mismatch_c} mismatch(es) — {high_c} HIGH confidence")
        else:
            print_success("No file extension mismatches detected")
    except Exception as exc:
        print_error(f"Mismatch phase failed: {exc}")
        logging.getLogger("forensic_harvester").exception("Mismatch error")

    # Generate reports
    print_section("GENERATING REPORTS")
    try:
        fmt = args.format
        if fmt == "all":
            report_paths = generate_all_reports(results, output_dir)
            for name, path in report_paths.items():
                print_success(f"{name.upper()}: {path}")
        elif fmt == "html":
            p = generate_html_report(results, output_dir)
            print_success(f"HTML: {p}")
        elif fmt == "csv":
            from .report_generator import generate_csv_report
            p = generate_csv_report(results, output_dir)
            print_success(f"CSV: {p}")
        elif fmt == "json":
            p = results.save_json(output_dir)
            print_success(f"JSON: {p}")
    except Exception as exc:
        print_error(f"Report generation failed: {exc}")
        logging.getLogger("forensic_harvester").exception("Report error")
        return 1

    # Final summary
    print_section("SCAN SUMMARY")
    print_status("Files Scanned",       str(results.total_files))
    print_status("Total Size",          results.total_size_human)
    print_status("Hashes Computed",     str(results.hashed_count))
    print_status("Mismatches Found",    colorize(str(results.mismatch_count),
                                                  Colors.RED if results.mismatch_count else Colors.GREEN))
    print_status("High-Risk Flags",     colorize(str(results.high_risk_count),
                                                  Colors.RED if results.high_risk_count else Colors.GREEN))
    print_status("Files with EXIF",     str(results.exif_count))
    print_status("Files with GPS",      str(results.gps_count))
    print_status("Output Directory",    str(output_dir))
    print()
    return 0


def cmd_carve(args: argparse.Namespace) -> int:
    """Execute the 'carve' subcommand: file carving from raw binary sources."""
    from .file_carver import carve_file, carve_directory

    target     = Path(args.target).resolve()
    output_dir = ensure_output_dir(Path(args.output))
    progress   = not args.no_progress

    if not target.exists():
        print_error(f"Target path does not exist: {target}")
        return 1

    print_section("FILE CARVING")
    print_status("Source",  str(target))
    print_status("Output",  str(output_dir))

    try:
        if target.is_file():
            print_info(f"Carving single file: {target.name}")
            carved = carve_file(target, show_progress=progress)
            if carved:
                from .file_carver import save_carved_files
                save_carved_files(carved, output_dir)
        else:
            print_info(f"Carving directory: {target}")
            carved = carve_directory(
                target, output_dir,
                recursive=not args.no_recursive,
                show_progress=progress,
            )

        print_section("CARVING RESULTS")
        if carved:
            print_success(f"Recovered {len(carved)} file(s)")
            # Group by type
            by_type: dict = {}
            for cf in carved:
                t = cf.type_name if hasattr(cf, 'type_name') else cf.get('type', 'Unknown')
                by_type[t] = by_type.get(t, 0) + 1
            for t, count in sorted(by_type.items(), key=lambda x: -x[1]):
                print_status(t, str(count))
            print_status("Saved to", str(output_dir))
        else:
            print_info("No embedded file signatures found in the source data.")

    except Exception as exc:
        print_error(f"Carving failed: {exc}")
        logging.getLogger("forensic_harvester").exception("Carving error")
        return 1

    return 0


def cmd_hash(args: argparse.Namespace) -> int:
    """Execute the 'hash' subcommand: hash computation or verification."""
    from .hash_engine import (
        hash_directory, hash_directory_dual,
        save_manifest, verify_against_manifest,
    )

    target    = Path(args.target).resolve()
    progress  = not args.no_progress
    recursive = not args.no_recursive

    if not target.exists():
        print_error(f"Target does not exist: {target}")
        return 1

    # Verification mode
    if args.verify:
        manifest_path = Path(args.verify)
        if not manifest_path.exists():
            print_error(f"Manifest not found: {manifest_path}")
            return 1

        print_section("HASH VERIFICATION")
        print_status("Target",   str(target))
        print_status("Manifest", str(manifest_path))

        verification = verify_against_manifest(target, manifest_path, show_progress=progress)

        match    = [r for r in verification if r["status"] == "MATCH"]
        mismatch = [r for r in verification if r["status"] == "MISMATCH"]
        missing  = [r for r in verification if r["status"] == "MISSING"]
        new      = [r for r in verification if r["status"] == "NEW"]

        print_section("VERIFICATION RESULTS")
        print_status("MATCH",    colorize(str(len(match)),    Colors.GREEN))
        print_status("MISMATCH", colorize(str(len(mismatch)), Colors.RED   if mismatch else Colors.GREEN))
        print_status("MISSING",  colorize(str(len(missing)),  Colors.YELLOW if missing  else Colors.GREEN))
        print_status("NEW",      colorize(str(len(new)),      Colors.CYAN))

        if mismatch:
            print()
            print_warning("Hash mismatches detected — files may have been modified:")
            for r in mismatch:
                print(f"    {Colors.RED}{r['path']}{Colors.RESET}")
                print(f"      Expected: {Colors.DIM}{r['expected']}{Colors.RESET}")
                print(f"      Actual:   {Colors.RED}{r['actual']}{Colors.RESET}")

        return 1 if mismatch else 0

    # Hash computation mode
    print_section("HASH COMPUTATION")
    print_status("Target",    str(target))
    print_status("Algorithm", args.algorithm.upper())

    if args.algorithm == "dual":
        results = hash_directory_dual(target, recursive=recursive, show_progress=progress)
    else:
        results = hash_directory(target, args.algorithm, recursive=recursive, show_progress=progress)

    print_section("RESULTS")
    algo = args.algorithm if args.algorithm != "dual" else "sha256"
    for r in results:
        h = r.get(algo) or r.get("sha256") or r.get("md5") or ""
        path = r.get("path", "")
        size = r.get("size_human", "")
        status = colorize("✓", Colors.GREEN) if h else colorize("✗", Colors.RED)
        print(f"  {status}  {Colors.DIM}{size:>10}{Colors.RESET}  "
              f"{Colors.CYAN}{h[:16] if h else 'ERROR':>18}…{Colors.RESET}  {path}")

    if args.output:
        output_dir = ensure_output_dir(Path(args.output))
        save_manifest(results, output_dir / "hash_manifest.json", algorithm=algo)
        print_success(f"Manifest saved to {output_dir / 'hash_manifest.json'}")

    success_count = sum(1 for r in results if r.get(algo) or r.get("sha256") or r.get("md5"))
    print()
    print_status("Files hashed", f"{success_count}/{len(results)}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """Execute the 'report' subcommand: generate reports from saved JSON."""
    from .report_generator import ScanResults, generate_html_report, generate_csv_report

    json_path  = Path(args.input)
    output_dir = ensure_output_dir(Path(args.output))

    if not json_path.exists():
        print_error(f"Input file not found: {json_path}")
        return 1

    print_section("REPORT GENERATION")
    print_status("Input",  str(json_path))
    print_status("Output", str(output_dir))
    print_status("Format", args.format)

    try:
        results = ScanResults.load_json(json_path)
        print_info(f"Loaded scan results: {results.total_files} files, "
                   f"generated {results.generated}")

        fmt = args.format
        if fmt in ("all", "html"):
            p = generate_html_report(results, output_dir)
            print_success(f"HTML report: {p}")
        if fmt in ("all", "csv"):
            p = generate_csv_report(results, output_dir)
            print_success(f"CSV report:  {p}")

    except Exception as exc:
        print_error(f"Report generation failed: {exc}")
        logging.getLogger("forensic_harvester").exception("Report error")
        return 1

    return 0


# ─── Entry Point ────────────────────────────────────────────────────────────────

def main(argv=None) -> int:
    """
    Main entry point for the ForensicHarvester CLI.

    Args:
        argv: Argument list (defaults to sys.argv[1:]).

    Returns:
        Exit code (0 = success, non-zero = error).
    """
    parser = build_parser()
    args   = parser.parse_args(argv)

    # Setup logging first
    logger = setup_logging(
        verbose=getattr(args, "verbose", False),
        log_file=getattr(args, "log_file", None),
    )

    # Print banner unless suppressed
    if not getattr(args, "no_banner", False):
        print_banner()

    # Dispatch to subcommand
    command = args.command
    try:
        if command == "scan":
            return cmd_scan(args)
        elif command == "carve":
            return cmd_carve(args)
        elif command == "hash":
            return cmd_hash(args)
        elif command == "report":
            return cmd_report(args)
        else:
            parser.print_help()
            return 1
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}Interrupted by user.{Colors.RESET}")
        return 130
    except Exception as exc:
        print_error(f"Unexpected error: {exc}")
        logger.exception("Unhandled exception in main")
        return 1


if __name__ == "__main__":
    sys.exit(main())
