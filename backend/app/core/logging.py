"""Structured JSON logging (never logs code content, snippets, or credentials)."""

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

_FORBIDDEN_LOG_KEYS = frozenset(
    {"code", "code_text", "snippet", "password", "token", "secret", "api_key"}
)


class JsonFormatter(logging.Formatter):
    """Format log records as single-line JSON with safe metadata only."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "extra_fields", None)
        if isinstance(extra, dict):
            for key, value in extra.items():
                if key.lower() not in _FORBIDDEN_LOG_KEYS:
                    payload[key] = value
        return json.dumps(payload, default=str)


def configure_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure root TrustPatch JSON logger."""
    logger = logging.getLogger("trustpatch")
    logger.setLevel(level)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
    logger.propagate = False
    return logger


def get_logger(name: str = "trustpatch") -> logging.Logger:
    """Return configured logger."""
    configure_logging()
    return logging.getLogger(name)
