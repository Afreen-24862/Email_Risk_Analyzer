"""
utils.py
========
Shared utility helpers: logging configuration, text-cleaning helpers,
and small formatting functions used across the application.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Any


def setup_logger(name: str, log_dir: Path, level: int = logging.INFO) -> logging.Logger:
    """
    Configure and return a logger that writes to both a rotating log file
    and the console.

    Args:
        name: Logger name (usually __name__ of the caller).
        log_dir: Directory where the log file should be written.
        level: Logging level.

    Returns:
        A configured logging.Logger instance.
    """
    log_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(name)

    if logger.handlers:
        # Avoid duplicate handlers if setup_logger is called multiple times.
        return logger

    logger.setLevel(level)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.FileHandler(log_dir / "email_risk_analyzer.log", encoding="utf-8")
    file_handler.setFormatter(formatter)
    file_handler.setLevel(level)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    console_handler.setLevel(level)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger


def generate_report_id() -> str:
    """Generate a unique, sortable report ID based on the current timestamp."""
    return datetime.now().strftime("ERA-%Y%m%d-%H%M%S%f")


def truncate_text(text: str, max_length: int = 120) -> str:
    """Truncate text to a maximum length, appending an ellipsis when trimmed."""
    text = text.strip()
    if len(text) <= max_length:
        return text
    return text[: max_length - 3].rstrip() + "..."


def safe_str(value: Any, default: str = "") -> str:
    """Safely coerce any value to a stripped string."""
    if value is None:
        return default
    return str(value).strip()


def strip_html_preview(html: str, limit: int = 500) -> str:
    """Return a plain-text preview of HTML content (basic tag stripping)."""
    text = re.sub(r"<[^>]+>", " ", html)
    text = re.sub(r"\s+", " ", text).strip()
    return truncate_text(text, limit)


def format_timestamp(dt: "datetime | str | None" = None) -> str:
    """Return a human-readable timestamp string.

    Accepts a datetime object, an ISO-format string (as stored in the
    database / analysis results), or None (uses the current time).
    """
    if dt is None:
        dt = datetime.now()
    elif isinstance(dt, str):
        try:
            dt = datetime.fromisoformat(dt)
        except ValueError:
            return dt
    return dt.strftime("%B %d, %Y at %I:%M %p")


def percentage(part: float, whole: float) -> float:
    """Return a safe percentage calculation, avoiding division by zero."""
    if whole == 0:
        return 0.0
    return round((part / whole) * 100, 2)
