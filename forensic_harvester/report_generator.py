"""
ForensicHarvester - report_generator.py
Forensic evidence report generation in HTML and CSV formats.

Produces structured, professional-grade forensic reports suitable for
chain-of-custody documentation. HTML reports use Jinja2 templating with
an embedded CSS stylesheet for a clean, printable layout. CSV reports
provide machine-readable output for ingestion by SIEM tools.
"""

import csv
import html
import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .utils import (
    DEFAULT_CSV_REPORT,
    DEFAULT_HTML_REPORT,
    DEFAULT_SCAN_JSON,
    VERSION,
    ensure_output_dir,
    human_readable_size,
    iso_timestamp,
)

logger = logging.getLogger("forensic_harvester.report_generator")

# ─── Jinja2 availability ───────────────────────────────────────────────────────

try:
    from jinja2 import Environment, BaseLoader
    _JINJA2_AVAILABLE = True
except ImportError:
    _JINJA2_AVAILABLE = False
    logger.warning("Jinja2 not installed — HTML reports will use built-in template fallback")


# ─── HTML Template ─────────────────────────────────────────────────────────────

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; script-src 'none'">
<title>ForensicHarvester Report — {{ report.generated }}</title>
<style>
  :root {
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #e6edf3; --muted: #8b949e; --accent: #58a6ff;
    --green: #3fb950; --yellow: #d29922; --red: #f85149;
    --font-mono: 'Courier New', Courier, monospace;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif;
         font-size: 14px; line-height: 1.6; padding: 0; }
  .container { max-width: 1400px; margin: 0 auto; padding: 24px; }

  /* Header */
  .report-header { background: var(--surface); border-bottom: 2px solid var(--accent);
                   padding: 32px 40px; margin-bottom: 32px; border-radius: 8px; }
  .report-header h1 { font-size: 28px; color: var(--accent); letter-spacing: 1px; margin-bottom: 8px; }
  .report-header h1 span { color: var(--text); }
  .report-header .subtitle { color: var(--muted); font-size: 13px; margin-bottom: 20px; }
  .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; }
  .meta-item { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 12px 16px; }
  .meta-item .label { font-size: 11px; text-transform: uppercase; color: var(--muted); letter-spacing: 0.5px; }
  .meta-item .value { font-size: 15px; font-weight: 600; margin-top: 4px; }

  /* Summary cards */
  .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
                  gap: 16px; margin-bottom: 32px; }
  .summary-card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
                  padding: 20px; text-align: center; }
  .summary-card .num { font-size: 36px; font-weight: 700; color: var(--accent); }
  .summary-card .lbl { color: var(--muted); font-size: 12px; text-transform: uppercase; margin-top: 4px; }
  .summary-card.warn .num { color: var(--yellow); }
  .summary-card.danger .num { color: var(--red); }
  .summary-card.ok .num { color: var(--green); }

  /* Sections */
  .section { margin-bottom: 40px; }
  .section-title { font-size: 18px; font-weight: 600; color: var(--accent); padding: 0 0 12px 0;
                   border-bottom: 1px solid var(--border); margin-bottom: 16px; }

  /* Tables */
  .tbl-wrap { overflow-x: auto; border-radius: 8px; border: 1px solid var(--border); }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  thead th { background: var(--surface); color: var(--muted); text-align: left;
             padding: 10px 14px; font-size: 11px; text-transform: uppercase;
             letter-spacing: 0.5px; border-bottom: 1px solid var(--border); white-space: nowrap; }
  tbody tr { border-bottom: 1px solid var(--border); transition: background 0.1s; }
  tbody tr:hover { background: rgba(88, 166, 255, 0.04); }
  tbody tr:last-child { border-bottom: none; }
  td { padding: 9px 14px; vertical-align: middle; }
  .mono { font-family: var(--font-mono); font-size: 12px; color: var(--muted); }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 11px;
           font-weight: 600; text-transform: uppercase; }
  .badge-green  { background: rgba(63,185,80,.15);  color: var(--green); }
  .badge-yellow { background: rgba(210,153,34,.15); color: var(--yellow); }
  .badge-red    { background: rgba(248,81,73,.15);  color: var(--red); }
  .badge-blue   { background: rgba(88,166,255,.15); color: var(--accent); }
  .badge-muted  { background: rgba(139,148,158,.1); color: var(--muted); }

  /* Truncated hash display */
  .hash-full { word-break: break-all; }
  .path-cell { max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  /* Footer */
  .report-footer { text-align: center; color: var(--muted); font-size: 12px;
                   padding: 32px 0; border-top: 1px solid var(--border); margin-top: 40px; }

  @media print {
    body { background: white; color: #111; }
    .report-header, .summary-card, .tbl-wrap { box-shadow: none; border-color: #ddd; }
  }
</style>
</head>
<body>
<div class="container">

  <!-- Header -->
  <div class="report-header">
    <h1>&#128269; ForensicHarvester <span>Evidence Report</span></h1>
    <p class="subtitle">Digital evidence acquisition and analysis report — generated by ForensicHarvester v{{ report.version }}</p>
    <div class="meta-grid">
      <div class="meta-item"><div class="label">Generated</div><div class="value">{{ report.generated }}</div></div>
      <div class="meta-item"><div class="label">Target</div><div class="value">{{ report.target }}</div></div>
      <div class="meta-item"><div class="label">Total Files</div><div class="value">{{ report.total_files }}</div></div>
      <div class="meta-item"><div class="label">Total Size</div><div class="value">{{ report.total_size_human }}</div></div>
      {% if report.investigator %}<div class="meta-item"><div class="label">Investigator</div><div class="value">{{ report.investigator }}</div></div>{% endif %}
      {% if report.case_number %}<div class="meta-item"><div class="label">Case #</div><div class="value">{{ report.case_number }}</div></div>{% endif %}
    </div>
  </div>

  <!-- Summary Cards -->
  <div class="summary-grid">
    <div class="summary-card"><div class="num">{{ report.total_files }}</div><div class="lbl">Total Files</div></div>
    <div class="summary-card ok"><div class="num">{{ report.hashed_count }}</div><div class="lbl">Hashes Computed</div></div>
    <div class="summary-card warn"><div class="num">{{ report.mismatch_count }}</div><div class="lbl">Type Mismatches</div></div>
    <div class="summary-card {% if report.high_risk_count > 0 %}danger{% else %}ok{% endif %}">
      <div class="num">{{ report.high_risk_count }}</div><div class="lbl">High-Risk Mismatches</div>
    </div>
    <div class="summary-card"><div class="num">{{ report.exif_count }}</div><div class="lbl">Files with EXIF</div></div>
    <div class="summary-card {% if report.gps_count > 0 %}warn{% else %}ok{% endif %}">
      <div class="num">{{ report.gps_count }}</div><div class="lbl">Files with GPS</div>
    </div>
    {% if report.carved_count is defined %}<div class="summary-card"><div class="num">{{ report.carved_count }}</div><div class="lbl">Carved Files</div></div>{% endif %}
  </div>

  <!-- Mismatches Section -->
  {% if mismatches %}
  <div class="section">
    <div class="section-title">&#9888;&#65039; Extension Mismatches (Anti-Forensics Detection)</div>
    <div class="tbl-wrap">
      <table>
        <thead><tr>
          <th>Filename</th><th>Declared Ext</th><th>Detected Type</th>
          <th>Confidence</th><th>Magic Bytes</th><th>Size</th><th>Details</th>
        </tr></thead>
        <tbody>
        {% for m in mismatches %}
        <tr>
          <td class="path-cell" title="{{ m.path }}">{{ m.filename }}</td>
          <td><span class="badge badge-blue">.{{ m.extension }}</span></td>
          <td>{{ m.detected_type }}</td>
          <td>
            {% if m.confidence == 'HIGH' %}<span class="badge badge-red">HIGH</span>
            {% elif m.confidence == 'MEDIUM' %}<span class="badge badge-yellow">MEDIUM</span>
            {% else %}<span class="badge badge-muted">LOW</span>{% endif %}
          </td>
          <td class="mono">{{ m.magic_bytes }}</td>
          <td class="mono">{{ m.size_human }}</td>
          <td style="max-width:300px;font-size:12px">{{ m.details[:120] }}{% if m.details|length > 120 %}…{% endif %}</td>
        </tr>
        {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
  {% endif %}

  <!-- File Inventory with Hashes -->
  <div class="section">
    <div class="section-title">&#128196; File Inventory &amp; Hash Manifest</div>
    <div class="tbl-wrap">
      <table>
        <thead><tr>
          <th>#</th><th>Path</th><th>Size</th><th>Modified</th>
          <th>MD5</th><th>SHA-256</th><th>Type</th>
        </tr></thead>
        <tbody>
        {% for i, f in files %}
        <tr>
          <td class="mono">{{ i + 1 }}</td>
          <td class="path-cell" title="{{ f.absolute_path }}">{{ f.path }}</td>
          <td class="mono">{{ f.size_human }}</td>
          <td class="mono">{{ f.modified if f.modified else '—' }}</td>
          <td class="mono">{{ f.md5[:16] if f.md5 else '—' }}…</td>
          <td class="mono">{{ f.sha256[:20] if f.sha256 else '—' }}…</td>
          <td>{{ f.detected_type if f.detected_type else f.extension }}</td>
        </tr>
        {% endfor %}
        </tbody>
      </table>
    </div>
  </div>

  <!-- EXIF / GPS Section -->
  {% if gps_files %}
  <div class="section">
    <div class="section-title">&#128205; Files with GPS Metadata</div>
    <div class="tbl-wrap">
      <table>
        <thead><tr><th>Filename</th><th>Coordinates</th><th>Camera</th><th>DateTime</th><th>Software</th></tr></thead>
        <tbody>
        {% for f in gps_files %}
        <tr>
          <td>{{ f.filename }}</td>
          <td class="mono">{{ f.coordinates }}</td>
          <td>{{ f.camera }}</td>
          <td class="mono">{{ f.datetime_orig }}</td>
          <td>{{ f.software }}</td>
        </tr>
        {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
  {% endif %}

  <!-- Footer -->
  <div class="report-footer">
    <p>ForensicHarvester v{{ report.version }} &nbsp;|&nbsp; Report generated {{ report.generated }} &nbsp;|&nbsp;
       This document is intended for authorized forensic investigators only.</p>
  </div>

</div>
</body>
</html>"""


# ─── Report Data Builder ────────────────────────────────────────────────────────

class ScanResults:
    """
    Aggregated results from a complete forensic scan.

    Holds the outputs from all sub-modules (hash_engine, metadata_extractor,
    mismatch_detector) and provides serialization and reporting methods.
    """

    def __init__(
        self,
        target: str,
        investigator: str = "",
        case_number: str = "",
    ) -> None:
        self.target       = target
        self.investigator = investigator
        self.case_number  = case_number
        self.generated    = iso_timestamp()
        self.version      = VERSION

        self.files:      List[Dict] = []   # Merged per-file records
        self.mismatches: List[Dict] = []   # MismatchResult.to_dict()
        self.carved:     List[Dict] = []   # CarvedFile summaries

    # ── Data ingestion ─────────────────────────────────────────────────────────

    def add_hash_results(self, hash_results: List[Dict]) -> None:
        """Merge hash records into the master file list."""
        existing = {f["path"]: f for f in self.files}
        for rec in hash_results:
            path = rec.get("path", "")
            if path in existing:
                existing[path].update(rec)
            else:
                existing[path] = dict(rec)
        self.files = list(existing.values())

    def add_metadata_results(self, meta_results: List[Dict]) -> None:
        """Merge metadata records into the master file list."""
        existing = {f.get("path", f.get("absolute_path", "")): f for f in self.files}
        for rec in meta_results:
            key = rec.get("path", rec.get("absolute_path", ""))
            if key in existing:
                existing[key].update(rec)
            else:
                existing[key] = dict(rec)
        self.files = list(existing.values())

    def add_mismatch_results(self, results: List) -> None:
        """
        Add mismatch detection results.

        Args:
            results: List of MismatchResult objects or dicts.
        """
        for r in results:
            d = r.to_dict() if hasattr(r, "to_dict") else dict(r)
            self.mismatches.append(d)
            # Also update the detected_type in the master file list
            for f in self.files:
                if f.get("path") and d.get("path") and (
                    Path(f["path"]).name == Path(d["path"]).name
                ):
                    f["detected_type"] = d.get("detected_type", "")
                    break

    def add_carved_files(self, carved: List) -> None:
        """Add carved file summaries."""
        for cf in carved:
            if hasattr(cf, "__dict__"):
                self.carved.append({
                    "index":     cf.index,
                    "type":      cf.type_name,
                    "extension": cf.extension,
                    "offset":    cf.offset,
                    "size":      cf.size,
                    "source":    cf.source,
                })
            else:
                self.carved.append(dict(cf))

    # ── Statistics ──────────────────────────────────────────────────────────────

    @property
    def total_files(self) -> int:
        return len(self.files)

    @property
    def total_size_bytes(self) -> int:
        return sum(f.get("size_bytes", 0) or 0 for f in self.files)

    @property
    def total_size_human(self) -> str:
        return human_readable_size(self.total_size_bytes)

    @property
    def hashed_count(self) -> int:
        return sum(1 for f in self.files if f.get("sha256") or f.get("md5"))

    @property
    def mismatch_count(self) -> int:
        return sum(1 for m in self.mismatches if m.get("is_mismatch"))

    @property
    def high_risk_count(self) -> int:
        return sum(1 for m in self.mismatches if m.get("is_mismatch") and m.get("confidence") == "HIGH")

    @property
    def exif_count(self) -> int:
        return sum(1 for f in self.files if f.get("exif", {}).get("available"))

    @property
    def gps_count(self) -> int:
        return sum(1 for f in self.files if f.get("exif", {}).get("has_gps"))

    @property
    def carved_count(self) -> int:
        return len(self.carved)

    def to_dict(self) -> Dict:
        """Serialize all scan results to a plain dict (JSON-safe)."""
        return {
            "tool":        "ForensicHarvester",
            "version":     self.version,
            "generated":   self.generated,
            "target":      self.target,
            "investigator": self.investigator,
            "case_number": self.case_number,
            "summary": {
                "total_files":      self.total_files,
                "total_size_bytes": self.total_size_bytes,
                "total_size_human": self.total_size_human,
                "hashed_count":     self.hashed_count,
                "mismatch_count":   self.mismatch_count,
                "high_risk_count":  self.high_risk_count,
                "exif_count":       self.exif_count,
                "gps_count":        self.gps_count,
                "carved_count":     self.carved_count,
            },
            "files":      self.files,
            "mismatches": self.mismatches,
            "carved":     self.carved,
        }

    # ── Persistence ─────────────────────────────────────────────────────────────

    def save_json(self, output_dir: Path) -> Path:
        """Save scan results as JSON."""
        output_dir = ensure_output_dir(Path(output_dir))
        out_path = output_dir / DEFAULT_SCAN_JSON
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2, default=str)
        logger.info("JSON results saved to %s", out_path)
        return out_path

    @classmethod
    def load_json(cls, json_path: Path) -> "ScanResults":
        """Load a ScanResults object from a saved JSON file."""
        with open(json_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        obj = cls(
            target=data.get("target", ""),
            investigator=data.get("investigator", ""),
            case_number=data.get("case_number", ""),
        )
        obj.generated = data.get("generated", iso_timestamp())
        obj.files      = data.get("files", [])
        obj.mismatches = data.get("mismatches", [])
        obj.carved     = data.get("carved", [])
        return obj


# ─── Report Generators ─────────────────────────────────────────────────────────

def generate_html_report(results: ScanResults, output_dir: Path) -> Path:
    """
    Generate a professional HTML forensic report.

    Uses Jinja2 templating if available, otherwise falls back to Python's
    built-in string formatting.

    Args:
        results: Populated ScanResults object.
        output_dir: Directory to write the HTML file into.

    Returns:
        Path to the generated HTML file.
    """
    output_dir = ensure_output_dir(Path(output_dir))
    out_path   = output_dir / DEFAULT_HTML_REPORT

    # Prepare template context
    active_mismatches = [m for m in results.mismatches if m.get("is_mismatch")]
    gps_files = []
    for f in results.files:
        exif = f.get("exif", {})
        if exif.get("has_gps") and exif.get("gps"):
            gps = exif["gps"]
            gps_files.append({
                "filename":     f.get("filename", Path(f.get("path", "")).name),
                "coordinates":  gps.get("coordinates", ""),
                "camera":       f"{exif.get('camera_make', '')} {exif.get('camera_model', '')}".strip(),
                "datetime_orig": exif.get("datetime_orig", ""),
                "software":     exif.get("software", ""),
            })

    report_meta = {
        "generated":       results.generated,
        "target":          results.target,
        "investigator":    results.investigator,
        "case_number":     results.case_number,
        "version":         results.version,
        "total_files":     results.total_files,
        "total_size_human": results.total_size_human,
        "hashed_count":    results.hashed_count,
        "mismatch_count":  results.mismatch_count,
        "high_risk_count": results.high_risk_count,
        "exif_count":      results.exif_count,
        "gps_count":       results.gps_count,
        "carved_count":    results.carved_count,
    }

    context = {
        "report":     report_meta,
        "mismatches": active_mismatches,
        "files":      list(enumerate(results.files)),
        "gps_files":  gps_files,
    }

    if _JINJA2_AVAILABLE:
            # Autoescape is mandatory: filenames, paths, EXIF fields, and mismatch
            # details come from scanned evidence and must not be interpreted as HTML.
            env  = Environment(loader=BaseLoader(), autoescape=True)
            tmpl = env.from_string(_HTML_TEMPLATE)
            html = tmpl.render(**context)
    else:
        # Minimal fallback without Jinja2
        html = _render_html_fallback(context)

    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(html)

    logger.info("HTML report written to %s", out_path)
    return out_path


def _escape_html(value) -> str:
    """Escape a value for safe inclusion in HTML text or an attribute."""
    return html.escape("" if value is None else str(value), quote=True)


def _render_html_fallback(context: Dict) -> str:
    """
    Minimal HTML report using Python string formatting (no Jinja2).
    Generates a readable but simpler report.

    All untrusted values are HTML-escaped here because this path bypasses
    Jinja2's autoescaping.
    """
    r = context["report"]
    e = _escape_html
    rows = ""
    for i, f in context["files"]:
        rows += (
            f"<tr><td>{i+1}</td><td>{e(f.get('path'))}</td>"
            f"<td>{e(f.get('size_human'))}</td>"
            f"<td>{e(f.get('modified'))}</td>"
            f"<td style='font-family:monospace'>{e((f.get('sha256') or '')[:32])}…</td></tr>\n"
        )
    mismatch_rows = ""
    for m in context["mismatches"]:
        mismatch_rows += (
            f"<tr><td>{e(m.get('filename'))}</td>"
            f"<td>.{e(m.get('extension'))}</td>"
            f"<td>{e(m.get('detected_type'))}</td>"
            f"<td>{e(m.get('confidence'))}</td>"
            f"<td style='font-family:monospace'>{e(m.get('magic_bytes'))}</td>"
            f"<td>{e(str(m.get('details') or '')[:100])}</td></tr>\n"
        )
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; script-src 'none'">
<title>ForensicHarvester Report</title>
<style>body{{font-family:sans-serif;background:#0d1117;color:#e6edf3;padding:20px}}
h1{{color:#58a6ff}}table{{border-collapse:collapse;width:100%;margin-bottom:30px}}
th{{background:#161b22;padding:8px;text-align:left;color:#8b949e}}
td{{padding:7px;border-bottom:1px solid #30363d}}</style></head>
<body>
<h1>&#128269; ForensicHarvester Report</h1>
<p>Generated: {e(r['generated'])} | Target: {e(r['target'])} | Files: {e(r['total_files'])}</p>
<h2>Mismatches ({e(r['mismatch_count'])})</h2>
<table><tr><th>Filename</th><th>Ext</th><th>Detected</th><th>Confidence</th><th>Magic</th><th>Details</th></tr>
{mismatch_rows}</table>
<h2>File Inventory</h2>
<table><tr><th>#</th><th>Path</th><th>Size</th><th>Modified</th><th>SHA-256 (truncated)</th></tr>
{rows}</table>
</body></html>"""


def generate_csv_report(results: ScanResults, output_dir: Path) -> Path:
    """
    Generate a CSV forensic report for ingestion by SIEM/spreadsheet tools.

    Writes one row per file with all available metadata fields.

    Args:
        results: Populated ScanResults object.
        output_dir: Directory to write the CSV file into.

    Returns:
        Path to the generated CSV file.
    """
    output_dir = ensure_output_dir(Path(output_dir))
    out_path   = output_dir / DEFAULT_CSV_REPORT

    fieldnames = [
        "path", "filename", "extension", "size_bytes", "size_human",
        "created", "modified", "accessed",
        "permissions", "owner", "group",
        "md5", "sha256",
        "detected_type", "is_mismatch", "mismatch_confidence",
        "has_exif", "has_gps", "gps_coordinates",
        "camera_make", "camera_model", "datetime_orig", "software",
        "inode",
    ]

    # Build mismatch lookup by filename
    mismatch_by_path: Dict[str, Dict] = {}
    for m in results.mismatches:
        mismatch_by_path[m.get("path", "")] = m

    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()

        for f in results.files:
            path = f.get("path", "")
            mismatch = mismatch_by_path.get(path, {})
            exif = f.get("exif", {}) or {}
            gps  = exif.get("gps", {}) or {}

            row = {
                "path":               path,
                "filename":           f.get("filename", Path(path).name),
                "extension":          f.get("extension", ""),
                "size_bytes":         f.get("size_bytes", ""),
                "size_human":         f.get("size_human", ""),
                "created":            f.get("created", ""),
                "modified":           f.get("modified", ""),
                "accessed":           f.get("accessed", ""),
                "permissions":        f.get("permissions", ""),
                "owner":              f.get("owner", ""),
                "group":              f.get("group", ""),
                "md5":                f.get("md5", ""),
                "sha256":             f.get("sha256", ""),
                "detected_type":      f.get("detected_type", mismatch.get("detected_type", "")),
                "is_mismatch":        mismatch.get("is_mismatch", False),
                "mismatch_confidence": mismatch.get("confidence", ""),
                "has_exif":           exif.get("available", False),
                "has_gps":            exif.get("has_gps", False),
                "gps_coordinates":    gps.get("coordinates", ""),
                "camera_make":        exif.get("camera_make", ""),
                "camera_model":       exif.get("camera_model", ""),
                "datetime_orig":      exif.get("datetime_orig", ""),
                "software":           exif.get("software", ""),
                "inode":              f.get("inode", ""),
            }
            writer.writerow(row)

    logger.info("CSV report written to %s (%d rows)", out_path, results.total_files)
    return out_path


def generate_all_reports(results: ScanResults, output_dir: Path) -> Dict[str, Path]:
    """
    Generate HTML, CSV, and JSON reports in a single call.

    Args:
        results: Populated ScanResults object.
        output_dir: Root directory for all output files.

    Returns:
        Dict mapping format name to output file path.
    """
    output_dir = ensure_output_dir(Path(output_dir))
    paths = {}

    paths["json"] = results.save_json(output_dir)
    paths["html"] = generate_html_report(results, output_dir)
    paths["csv"]  = generate_csv_report(results, output_dir)

    logger.info("All reports generated in %s", output_dir)
    return paths
