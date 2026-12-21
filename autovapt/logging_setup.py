"""Centralized logging + secret redaction.

A single RedactingFilter ensures credentials, cookies and auth headers never land
in the log file or console, satisfying the "redacted evidence" requirement at the
logging layer too.
"""
from __future__ import annotations

import logging
import os
import re
import sys
from datetime import datetime

try:
    from rich.logging import RichHandler
    _HAS_RICH = True
except Exception:  # pragma: no cover
    _HAS_RICH = False

# Patterns to scrub from any log line.
_REDACT_PATTERNS = [
    (re.compile(r"(password=)[^&\s\"']+", re.I), r"\1***REDACTED***"),
    (re.compile(r"(passwd=)[^&\s\"']+", re.I), r"\1***REDACTED***"),
    (re.compile(r"(authorization:\s*)(\S+)", re.I), r"\1***REDACTED***"),
    (re.compile(r"(cookie:\s*)(.+)", re.I), r"\1***REDACTED***"),
    (re.compile(r"(api[_-]?key=)[^&\s\"']+", re.I), r"\1***REDACTED***"),
    (re.compile(r"(token=)[^&\s\"']+", re.I), r"\1***REDACTED***"),
]


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
            for pat, repl in _REDACT_PATTERNS:
                msg = pat.sub(repl, msg)
            record.msg = msg
            record.args = ()
        except Exception:
            pass
        return True


def setup_logging(output_dir: str, verbose: bool = False, quiet: bool = False) -> logging.Logger:
    os.makedirs(output_dir, exist_ok=True)
    logfile = os.path.join(output_dir, f"autovapt-{datetime.now():%Y%m%d-%H%M%S}.log")

    logger = logging.getLogger("autovapt")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()
    logger.propagate = False

    redactor = RedactingFilter()

    # Console handler
    level = logging.WARNING if quiet else (logging.DEBUG if verbose else logging.INFO)
    if _HAS_RICH:
        console = RichHandler(rich_tracebacks=True, show_path=False, show_time=True,
                              omit_repeated_times=False)
        console.setLevel(level)
    else:
        console = logging.StreamHandler(sys.stderr)
        console.setLevel(level)
        console.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S"))
    console.addFilter(redactor)
    logger.addHandler(console)

    # Full-detail file handler (also redacted)
    fh = logging.FileHandler(logfile, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    fh.addFilter(redactor)
    logger.addHandler(fh)

    logger.debug("Logging initialized -> %s", logfile)
    return logger


def get_logger() -> logging.Logger:
    return logging.getLogger("autovapt")
