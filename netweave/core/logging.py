"""Structured logging.

* A JSON lines file in ``<data_dir>/logs/netweave.log`` (rotated, mode 0600).
* Human readable warnings and errors on stderr.
* Every record passes through :func:`netweave.core.security.redact`.
"""

from __future__ import annotations

import json
import logging
import logging.handlers
from datetime import UTC, datetime
from typing import Any

from netweave.core.config import Settings
from netweave.core.security import PRIVATE_FILE_MODE, ensure_private_dir, redact

LOGGER_NAME = "netweave"
_STANDARD_ATTRS = set(logging.makeLogRecord({}).__dict__) | {"message", "asctime"}


class RedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        record.msg = redact(message)
        record.args = None
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _STANDARD_ATTRS and not key.startswith("_"):
                payload[key] = (
                    value if isinstance(value, int | float | bool) else redact(str(value))
                )
        if record.exc_info:
            payload["exception"] = redact(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False)


def get_logger(name: str | None = None) -> logging.Logger:
    return logging.getLogger(f"{LOGGER_NAME}.{name}" if name else LOGGER_NAME)


def configure_logging(settings: Settings, *, console: bool = True) -> None:
    """Configure the ``netweave`` logger. Safe to call more than once."""
    logger = logging.getLogger(LOGGER_NAME)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    logger.setLevel(settings.general.log_level)
    logger.propagate = False

    ensure_private_dir(settings.log_dir)
    log_file = settings.log_dir / "netweave.log"
    file_handler = logging.handlers.RotatingFileHandler(
        log_file, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    log_file.chmod(PRIVATE_FILE_MODE)
    file_handler.setFormatter(JsonFormatter())
    file_handler.addFilter(RedactionFilter())
    logger.addHandler(file_handler)

    if console:
        stream = logging.StreamHandler()
        stream.setLevel(logging.WARNING)
        stream.setFormatter(logging.Formatter("netweave: %(levelname)s: %(message)s"))
        stream.addFilter(RedactionFilter())
        logger.addHandler(stream)
