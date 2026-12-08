"""STIX 2.1 objects for the compiled indicators, ready for OpenCTI or any TAXII client.

Every indicator gets an identifier derived from its type and value, so pulling the set again
updates the record a consumer already holds instead of adding a duplicate. The producer is a
fixed `identity`, also derived, so the same instance always signs the same way.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime
from typing import Any

from app.models.job import Verdict
from app.services.ioc import Indicator, hash_algorithm

SPEC_VERSION = "2.1"
STIX_MEDIA_TYPE = "application/stix+json;version=2.1"
TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
IDENTITY_NAME = "XenoProxy"

# A fixed namespace: changing it would make every consumer see new records.
NAMESPACE = uuid.UUID("5d1c1d7e-6a0f-4c7a-9c1e-3f0b7b3c2a11")
IDENTITY_ID = f"identity--{uuid.uuid5(NAMESPACE, 'identity:xenoproxy')}"

_CONFIDENCE = {Verdict.MALICIOUS: 85, Verdict.SUSPICIOUS: 50}


def timestamp(value: datetime | None) -> str:
    """STIX timestamp: UTC, millisecond precision, trailing Z."""
    moment = value or datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    moment = moment.astimezone(UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def escape(value: str) -> str:
    """Escape a value for a quoted STIX pattern literal."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def pattern(kind: str, value: str) -> str:
    text = escape(value)
    if kind == "ip":
        family = "ipv6-addr" if ipaddress.ip_address(value).version == 6 else "ipv4-addr"
        return f"[{family}:value = '{text}']"
    if kind == "domain":
        return f"[domain-name:value = '{text}']"
    if kind == "url":
        return f"[url:value = '{text}']"
    if kind == "hash":
        return f"[file:hashes.'{hash_algorithm(value)}' = '{text}']"
    raise ValueError(f"unsupported indicator type: {kind}")


def indicator_id(kind: str, value: str) -> str:
    return f"indicator--{uuid.uuid5(NAMESPACE, f'{kind}:{value}')}"


def identity() -> dict[str, Any]:
    return {
        "type": "identity",
        "spec_version": SPEC_VERSION,
        "id": IDENTITY_ID,
        "created": "2024-01-01T00:00:00.000Z",
        "modified": "2024-01-01T00:00:00.000Z",
        "name": IDENTITY_NAME,
        "identity_class": "system",
    }


def to_stix(indicator: Indicator) -> dict[str, Any]:
    """One STIX `indicator` object."""
    first = timestamp(indicator.first_seen)
    last = timestamp(indicator.last_seen or indicator.first_seen)
    malicious = indicator.verdict is Verdict.MALICIOUS
    confidence = _CONFIDENCE.get(indicator.verdict, 0)
    if indicator.score is not None:
        confidence = max(0, min(100, indicator.score))
    labels = sorted({f"xenoproxy:{indicator.origin}", *indicator.tags})
    return {
        "type": "indicator",
        "spec_version": SPEC_VERSION,
        "id": indicator_id(indicator.kind, indicator.value),
        "created_by_ref": IDENTITY_ID,
        "created": first,
        "modified": last,
        "name": indicator.value,
        "description": (
            f"{indicator.verdict.value} {indicator.kind} reported by "
            f"{', '.join(sorted(indicator.sources)) or 'XenoProxy'}."
        ),
        "indicator_types": ["malicious-activity" if malicious else "anomalous-activity"],
        "pattern": pattern(indicator.kind, indicator.value),
        "pattern_type": "stix",
        "valid_from": first,
        "confidence": confidence,
        "labels": labels,
        "x_xenoproxy_verdict": indicator.verdict.value,
        "x_xenoproxy_score": indicator.score,
        "x_xenoproxy_origin": indicator.origin,
        "x_xenoproxy_sources": sorted(indicator.sources),
        "x_xenoproxy_job_ids": sorted(indicator.job_ids),
    }


def objects(indicators: list[Indicator], *, with_identity: bool = True) -> list[dict[str, Any]]:
    found = [to_stix(indicator) for indicator in indicators]
    return ([identity()] if with_identity else []) + found


def bundle(stix_objects: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": stix_objects,
    }
