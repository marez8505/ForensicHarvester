"""
ForensicHarvester - utils.py
Shared utilities, logging configuration, constants, and terminal color output.
"""

import logging
import os
import re
import sys
import time
import unicodedata
from datetime import datetime
from pathlib import Path
from typing import Optional


# ─── ANSI Color Codes ──────────────────────────────────────────────────────────

class Colors:
    """ANSI terminal color codes with automatic fallback for non-TTY environments."""

    _ENABLED = sys.stdout.isatty() and os.name != 'nt' or (
        os.name == 'nt' and os.environ.get('ANSICON') or
        os.environ.get('COLORTERM') in ('truecolor', '24bit')
    )

    RESET    = "\033[0m"   if _ENABLED else ""
    BOLD     = "\033[1m"   if _ENABLED else ""
    DIM      = "\033[2m"   if _ENABLED else ""

    RED      = "\033[91m"  if _ENABLED else ""
    GREEN    = "\033[92m"  if _ENABLED else ""
    YELLOW   = "\033[93m"  if _ENABLED else ""
    BLUE     = "\033[94m"  if _ENABLED else ""
    MAGENTA  = "\033[95m"  if _ENABLED else ""
    CYAN     = "\033[96m"  if _ENABLED else ""
    WHITE    = "\033[97m"  if _ENABLED else ""

    # Semantic aliases
    SUCCESS  = GREEN
    WARNING  = YELLOW
    ERROR    = RED
    INFO     = CYAN
    HEADER   = MAGENTA
    MUTED    = DIM


# ─── Terminal Output Sanitization ──────────────────────────────────────────────

# CSI (ESC [ ... final byte), OSC (ESC ] ... BEL or ST), and DCS/PM/APC/SOS
# (ESC P/X/^_ ... ST) sequences.  Remaining lone ESC characters are removed
# separately below.
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:"
    r"\[[0-?]*[ -/]*[@-~]"                 # CSI
    r"|\][^\x07\x1b]*(?:\x07|\x1b\\)"      # OSC
    r"|[PX^_][^\x1b]*(?:\x1b\\)"           # DCS, PM, APC, SOS
    r")"
)

# C0 controls except TAB/LF/CR, plus C1 controls.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f-\x9f]")


def sanitize_terminal(value) -> str:
    """
    Remove terminal escape/control sequences and Unicode format characters.

    Untrusted filenames, paths, and log messages are printed to the terminal.
    ANSI/OSC sequences can change the title, colors, or cursor position, and
    Unicode format characters (e.g. RIGHT-TO-LEFT OVERRIDE) can disguise
    visible text.  Printable text, tabs, newlines, and carriage returns are
    preserved.

    Args:
        value: Value to sanitize; non-strings are converted with str().

    Returns:
        The sanitized string.
    """
    text = value if isinstance(value, str) else str(value)
    text = _ANSI_ESCAPE_RE.sub("", text)
    text = text.replace("\x1b", "")
    text = _CONTROL_CHARS_RE.sub("", text)
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def colorize(text: str, color: str) -> str:
    """Wrap text in a color code with automatic reset."""
    return f"{color}{text}{Colors.RESET}"


def print_banner() -> None:
    """Print the ForensicHarvester ASCII banner."""
    banner = f"""
{Colors.CYAN}{Colors.BOLD}
 ███████╗ ██████╗ ██████╗ ███████╗███╗   ██╗███████╗██╗ ██████╗
 ██╔════╝██╔═══██╗██╔══██╗██╔════╝████╗  ██║██╔════╝██║██╔════╝
 █████╗  ██║   ██║██████╔╝█████╗  ██╔██╗ ██║███████╗██║██║
 ██╔══╝  ██║   ██║██╔══██╗██╔══╝  ██║╚██╗██║╚════██║██║██║
 ██║     ╚██████╔╝██║  ██║███████╗██║ ╚████║███████║██║╚██████╗
 ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚══════╝╚═╝ ╚═════╝

{Colors.RESET}{Colors.MAGENTA}  ██╗  ██╗ █████╗ ██████╗ ██╗   ██╗███████╗███████╗████████╗███████╗██████╗
  ██║  ██║██╔══██╗██╔══██╗██║   ██║██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗
  ███████║███████║██████╔╝██║   ██║█████╗  ███████╗   ██║   █████╗  ██████╔╝
  ██╔══╝  ██║   ██║██╔══██╗╚██╗ ██╔╝██╔══╝  ╚════██║   ██║   ██╔══╝  ██╔══██╗
  ██║  ██║██║  ██║██║  ██║ ╚████╔╝ ███████╗███████║   ██║   ███████╗██║  ██║
  ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝╚══════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
{Colors.RESET}
{Colors.DIM}  Digital Evidence Acquisition & File Carving Tool  |  v1.0.0{Colors.RESET}
{Colors.DIM}  ─────────────────────────────────────────────────────────────{Colors.RESET}
"""
    print(banner)


def print_section(title: str) -> None:
    """Print a formatted section header."""
    width = 60
    line = "─" * width
    print(f"\n{Colors.CYAN}{Colors.BOLD}{line}{Colors.RESET}")
    print(f"{Colors.CYAN}{Colors.BOLD}  {title}{Colors.RESET}")
    print(f"{Colors.CYAN}{Colors.BOLD}{line}{Colors.RESET}")


def print_status(label: str, value: str, color: str = Colors.WHITE) -> None:
    """Print a key-value status line."""
    print(f"  {Colors.DIM}{sanitize_terminal(label):<24}{Colors.RESET}{color}{sanitize_terminal(str(value))}{Colors.RESET}")


def print_success(message: str) -> None:
    """Print a success message."""
    print(f"  {Colors.GREEN}✓{Colors.RESET}  {sanitize_terminal(message)}")


def print_warning(message: str) -> None:
    """Print a warning message."""
    print(f"  {Colors.YELLOW}⚠{Colors.RESET}  {sanitize_terminal(message)}")


def print_error(message: str) -> None:
    """Print an error message."""
    print(f"  {Colors.RED}✗{Colors.RESET}  {sanitize_terminal(message)}", file=sys.stderr)


def print_info(message: str) -> None:
    """Print an informational message."""
    print(f"  {Colors.CYAN}ℹ{Colors.RESET}  {sanitize_terminal(message)}")


# ─── Logging Setup ─────────────────────────────────────────────────────────────

class ForensicFormatter(logging.Formatter):
    """Custom log formatter with color-coded levels."""

    LEVEL_COLORS = {
        logging.DEBUG:    Colors.DIM,
        logging.INFO:     Colors.CYAN,
        logging.WARNING:  Colors.YELLOW,
        logging.ERROR:    Colors.RED,
        logging.CRITICAL: Colors.RED + Colors.BOLD,
    }

    def format(self, record: logging.LogRecord) -> str:
        color = self.LEVEL_COLORS.get(record.levelno, Colors.RESET)
        timestamp = datetime.fromtimestamp(record.created).strftime("%H:%M:%S")
        level = f"{color}{record.levelname:<8}{Colors.RESET}"
        module = f"{Colors.DIM}{record.module}{Colors.RESET}"
        message = sanitize_terminal(record.getMessage())
        return f"{Colors.DIM}[{timestamp}]{Colors.RESET} {level} {module}: {message}"


class PlainFormatter(logging.Formatter):
    """Plain-text log formatter that strips terminal escape/control sequences."""

    def format(self, record: logging.LogRecord) -> str:
        return sanitize_terminal(super().format(record))


def setup_logging(verbose: bool = False, log_file: Optional[str] = None) -> logging.Logger:
    """
    Configure and return the root ForensicHarvester logger.

    Args:
        verbose: If True, set level to DEBUG; otherwise INFO.
        log_file: Optional file path to write logs to disk.

    Returns:
        Configured Logger instance.
    """
    logger = logging.getLogger("forensic_harvester")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()

    # Console handler
    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(ForensicFormatter())
    logger.addHandler(console)

    # File handler (plain text, no ANSI)
    if log_file:
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        plain_formatter = PlainFormatter(
            "[%(asctime)s] %(levelname)-8s %(module)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
        file_handler.setFormatter(plain_formatter)
        logger.addHandler(file_handler)

    return logger


# ─── Progress Indicator ────────────────────────────────────────────────────────

class ProgressBar:
    """Simple terminal progress bar for long-running operations."""

    def __init__(self, total: int, prefix: str = "Progress", width: int = 40) -> None:
        self.total = max(total, 1)
        self.prefix = prefix
        self.width = width
        self.current = 0
        self.start_time = time.time()

    def update(self, count: int = 1, label: str = "") -> None:
        """Advance the progress bar by count steps."""
        self.current = min(self.current + count, self.total)
        self._render(label)

    def set(self, value: int, label: str = "") -> None:
        """Set the progress bar to an absolute value."""
        self.current = min(max(value, 0), self.total)
        self._render(label)

    def _render(self, label: str = "") -> None:
        filled = int(self.width * self.current / self.total)
        bar = (
            f"{Colors.GREEN}{'█' * filled}{Colors.DIM}{'░' * (self.width - filled)}{Colors.RESET}"
        )
        pct = self.current / self.total * 100
        elapsed = time.time() - self.start_time
        eta = ""
        if self.current > 0 and self.current < self.total:
            remaining = (elapsed / self.current) * (self.total - self.current)
            eta = f" ETA: {remaining:.0f}s"

        suffix = f" {sanitize_terminal(label):<30}" if label else ""
        line = f"\r  {Colors.BOLD}{self.prefix}{Colors.RESET} [{bar}] {pct:5.1f}%{eta}{suffix}"
        sys.stdout.write(line)
        sys.stdout.flush()

        if self.current >= self.total:
            print()  # newline at completion

    def finish(self, message: str = "Complete") -> None:
        """Mark progress as complete."""
        self.set(self.total, message)


# ─── File System Utilities ─────────────────────────────────────────────────────

def safe_file_size(path: Path) -> int:
    """
    Return file size in bytes, or 0 on permission/IO error.

    Args:
        path: Path to the file.

    Returns:
        File size in bytes.
    """
    try:
        return path.stat().st_size
    except (OSError, PermissionError):
        return 0


def human_readable_size(size_bytes: int) -> str:
    """
    Convert byte count to human-readable string (e.g., '4.2 MB').

    Args:
        size_bytes: Size in bytes.

    Returns:
        Human-readable size string.
    """
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes //= 1024
    return f"{size_bytes:.1f} PB"


def collect_files(target: Path, recursive: bool = True) -> list:
    """
    Collect all regular files from a target path, skipping unreadable entries.

    Args:
        target: Root directory or single file path.
        recursive: Whether to recurse into subdirectories.

    Returns:
        List of Path objects for each discovered file.
    """
    files = []
    if target.is_file():
        return [target]

    if not target.is_dir():
        return []

    try:
        pattern = "**/*" if recursive else "*"
        for entry in target.glob(pattern):
            if entry.is_file():
                files.append(entry)
    except PermissionError as exc:
        logging.getLogger("forensic_harvester").warning(
            "Permission denied accessing %s: %s", target, exc
        )

    return sorted(files)


def ensure_output_dir(path: Path) -> Path:
    """
    Create output directory (and parents) if it does not exist.

    Args:
        path: Directory path to create.

    Returns:
        The resolved Path.

    Raises:
        OSError: If directory cannot be created.
    """
    path = Path(path).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


# ─── Timestamp Utilities ───────────────────────────────────────────────────────

def iso_timestamp(ts: Optional[float] = None) -> str:
    """
    Return an ISO-8601 timestamp string.

    Args:
        ts: Unix timestamp (defaults to now).

    Returns:
        ISO-8601 formatted string, e.g. '2026-03-31T10:29:00'.
    """
    dt = datetime.fromtimestamp(ts) if ts is not None else datetime.now()
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


def format_timestamp(ts: float) -> str:
    """
    Return a human-readable timestamp for display.

    Args:
        ts: Unix timestamp.

    Returns:
        Formatted string, e.g. '2026-03-31 10:29:00'.
    """
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


# ─── Constants ─────────────────────────────────────────────────────────────────

VERSION = "1.0.0"
TOOL_NAME = "ForensicHarvester"
TOOL_DESCRIPTION = "Digital Evidence Acquisition & File Carving Tool"

# Chunk size for reading files during hashing and carving (8 MB)
CHUNK_SIZE = 8 * 1024 * 1024

# Default report filename stems
DEFAULT_SCAN_JSON   = "scan_results.json"
DEFAULT_HTML_REPORT = "forensic_report.html"
DEFAULT_CSV_REPORT  = "forensic_report.csv"
