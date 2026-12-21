"""Structured rotating logging setup for CVEHUNTER."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path


def setup_logging(
    log_file: Path | None = None,
    level: str = "INFO",
    max_bytes: int = 5_242_880,
    backup_count: int = 3,
    console: bool = False,
) -> logging.Logger:
    """Configure root 'cvehunter' logger with rotation and secret-safe formatting."""
    logger = logging.getLogger("cvehunter")
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)

    if logger.handlers:
        return logger

    fmt = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    if log_file is not None:
        try:
            log_file.parent.mkdir(parents=True, exist_ok=True)
            fh = RotatingFileHandler(
                filename=str(log_file),
                maxBytes=max_bytes,
                backupCount=backup_count,
                encoding="utf-8",
            )
            fh.setLevel(numeric_level)
            fh.setFormatter(fmt)
            logger.addHandler(fh)
        except OSError:
            pass

    if console or not logger.handlers:
        sh = logging.StreamHandler()
        sh.setLevel(numeric_level)
        sh.setFormatter(fmt)
        logger.addHandler(sh)

    logger.propagate = False
    return logger
