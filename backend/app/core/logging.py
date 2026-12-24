"""Structured JSON logging with request correlation and secret redaction."""

from __future__ import annotations

import json
import logging
import logging.config
import re
from contextvars import ContextVar
from pathlib import Path
from typing import Any

import structlog

request_id_var: ContextVar[str] = ContextVar("request_id", default="-")
actor_var: ContextVar[str] = ContextVar("actor", default="-")
user_agent_var: ContextVar[str | None] = ContextVar("user_agent", default=None)

_SENSITIVE_KEYS = re.compile(
    r"(password|secret|token|api_key|apikey|authorization|cookie|client_secret|private)",
    re.IGNORECASE,
)
_CONTROL_CHARS = re.compile(r"[\r\n\x00-\x08\x0b\x0c\x0e-\x1f]")
_CREDENTIAL_IN_URL = re.compile(
    r"(?i)\b(key|apikey|api_key|token|access_token|auth|password|secret|signature)"
    r"=[^&\s\"']+"
)
_CREDENTIAL_IN_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@]+@")


def _redact(_logger: Any, _name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    for key, value in list(event_dict.items()):
        if _SENSITIVE_KEYS.search(key):
            event_dict[key] = "[redacted]"
        elif isinstance(value, str):
            event_dict[key] = _CONTROL_CHARS.sub(" ", value)[:2000]
    return event_dict


def _add_context(_logger: Any, _name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    event_dict["request_id"] = request_id_var.get()
    event_dict["actor"] = actor_var.get()
    return event_dict


class CredentialScrubber(logging.Filter):
    """Strip credentials that third-party libraries put in a logged URL.

    Several providers authenticate with a query parameter, and httpx logs the
    full request URL, so without this filter a key would reach the logs through
    a library we do not control.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        scrubbed = _CREDENTIAL_IN_URL.sub(r"\1=[redacted]", message)
        scrubbed = _CREDENTIAL_IN_USERINFO.sub(r"\1[redacted]@", scrubbed)
        if scrubbed != message:
            record.msg = scrubbed
            record.args = ()
        return True


# The steps every line goes through, whether this code or a library wrote it.
_SHARED_PROCESSORS: list[Any] = [
    structlog.contextvars.merge_contextvars,
    structlog.processors.add_log_level,
    structlog.processors.TimeStamper(fmt="iso", utc=True),
    _add_context,
    _redact,
    structlog.processors.StackInfoRenderer(),
    structlog.processors.format_exc_info,
]


def json_formatter() -> logging.Formatter:
    """Format the standard library's records like the application's own lines."""
    return structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=[structlog.stdlib.add_logger_name, *_SHARED_PROCESSORS],
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            structlog.processors.JSONRenderer(),
        ],
    )


# A file because uvicorn reads one, and must have it before it logs its first line.
LOG_CONFIG: dict[str, Any] = json.loads(
    Path(__file__).with_name("log_config.json").read_text("utf-8")
)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    if not root.handlers:
        logging.config.dictConfig(LOG_CONFIG)
    root.setLevel(level)
    # These libraries log full request URLs at INFO, which is noise at best and a
    # credential leak at worst; the scrubber above is the second line of defence.
    for noisy in ("httpx", "httpcore", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    structlog.configure(
        processors=[*_SHARED_PROCESSORS, structlog.processors.JSONRenderer()],
        wrapper_class=structlog.make_filtering_bound_logger(logging.getLevelName(level)),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str) -> Any:
    return structlog.get_logger(name)
