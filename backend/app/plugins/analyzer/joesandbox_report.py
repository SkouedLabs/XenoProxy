"""Reads what the native view needs out of a Joe Sandbox report, without the HTML.

The JSON report ("jsonfixed") and the IOC list are the two downloads this reads. The
report layout below was checked against one real Cloud Basic report (a URL analysis):
`analysis.detection.score`, `analysis.confidence.score`, `analysis.contacted.{ips,
domains,urls}` and `analysis.dropped.file`, each contacted item carrying its own
`malicious` flag. Anything outside that layout falls back to a key-name search at any
depth. A key it does not recognise is simply not shown, never guessed at.

Nothing here calls the network. The signatures layout when a report has some, and the
file-sample layout, are not seen yet: a report with no signature has `"signatures": ""`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")

_IP_KEYS = frozenset({"ip", "ips", "contacted_ips", "dst_ip", "destination_ip"})
_DOMAIN_KEYS = frozenset({"domain", "domains", "contacted_domains", "dns_names", "hostname"})
_URL_KEYS = frozenset({"url", "urls", "contacted_urls"})
_HASH_KEYS = frozenset({"sha256", "dropped_hashes", "hashes"})
_SIGNATURE_KEYS = frozenset({"signatures"})
_SCREENSHOT_KEYS = frozenset({"screenshots"})
_LIMIT = 200


def _walk(node: Any, keys: frozenset[str]) -> Iterator[Any]:
    """Every value stored under one of `keys`, at any depth of a JSON document."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key.lower() in keys:
                yield value
            yield from _walk(value, keys)
    elif isinstance(node, list):
        for item in node:
            yield from _walk(item, keys)


def _strings(values: Iterator[Any], *, pattern: re.Pattern[str] | None = None) -> list[str]:
    """Distinct, non-empty strings from values that are either a string or a list of them."""
    seen: dict[str, None] = {}
    for value in values:
        candidates = value if isinstance(value, list) else [value]
        for candidate in candidates:
            if not isinstance(candidate, str):
                continue
            text = candidate.strip()
            if not text or (pattern is not None and not pattern.match(text)):
                continue
            seen.setdefault(text, None)
    return list(seen)[:_LIMIT]


def _number(values: Iterator[Any]) -> int | float | None:
    """The first numeric value, ignoring booleans."""
    for value in values:
        if isinstance(value, bool):
            continue
        if isinstance(value, (int, float)):
            return value
    return None


def _signature_entries(value: Any) -> list[Any]:
    """The entries of one `signatures` value, whatever shape Joe wrote it in.

    Seen in real reports: a list of objects with a name, a list of plain strings, and a
    dict that wraps a list of strings (`{"signare": ["...", "..."]}` on a phishing page).
    """
    if isinstance(value, dict):
        if any(key in value for key in ("name", "@name", "signature")):
            return [value]
        return [
            item
            for inner in value.values()
            for item in (inner if isinstance(inner, list) else [inner])
        ]
    if isinstance(value, list):
        return value
    return []


def _signatures(document: Any) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for value in _walk(document, _SIGNATURE_KEYS):
        for entry in _signature_entries(value):
            if isinstance(entry, str):
                entry = {"name": entry}
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or entry.get("@name") or entry.get("signature") or "")
            name = name.strip()
            if not name:
                continue
            found.append(
                {
                    "name": name[:200],
                    "description": str(entry.get("description") or "")[:500],
                    "severity": str(entry.get("severity") or entry.get("score") or "")[:32],
                }
            )
    # The same signature is often reported once per run; keep it once.
    unique: dict[str, dict[str, str]] = {}
    for entry in found:
        unique.setdefault(entry["name"], entry)
    return list(unique.values())[:_LIMIT]


def _flag(value: Any) -> bool:
    """Joe writes the flag as a boolean or as the string "true"/"false"."""
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def _items(node: Any, key: str) -> list[dict[str, Any]]:
    """The entries of `contacted.<section>.<key>`, which is a list or a single object."""
    section = node.get(key) if isinstance(node, dict) else None
    if isinstance(section, dict):
        for inner in section.values():
            section = inner
            break
    if isinstance(section, dict):
        return [section]
    return [entry for entry in section or [] if isinstance(entry, dict)]


def _structured(document: Any) -> dict[str, Any] | None:
    """The reading of a report laid out as Joe Sandbox writes it, or None when it is not."""
    analysis = document.get("analysis") if isinstance(document, dict) else None
    detection = analysis.get("detection") if isinstance(analysis, dict) else None
    if not isinstance(detection, dict):
        return None
    confidence = analysis.get("confidence")
    contacted = analysis.get("contacted") if isinstance(analysis.get("contacted"), dict) else {}
    ips, domains, urls = [], [], []
    bad: dict[str, list[str]] = {"ips": [], "domains": [], "urls": [], "hashes": []}
    for entry in _items(contacted.get("ips"), "ip"):
        value = str(entry.get("$") or "").strip()
        if _IPV4.match(value):
            ips.append(value)
            if _flag(entry.get("@malicious")):
                bad["ips"].append(value)
    for kind, name_key, seen, hits in (
        ("domains", "domain", domains, bad["domains"]),
        ("urls", "url", urls, bad["urls"]),
    ):
        for entry in _items(contacted.get(kind), name_key):
            value = str(entry.get("name") or "").strip()
            if value:
                seen.append(value)
                if _flag(entry.get("malicious")):
                    hits.append(value)
    dropped = analysis.get("dropped")
    for entry in _items(dropped, "file"):
        value = str(entry.get("sha256") or "").strip().lower()
        if _SHA256.match(value) and _flag(entry.get("malicious")):
            bad["hashes"].append(value)
    score = detection.get("score")
    certainty = confidence.get("score") if isinstance(confidence, dict) else None
    return {
        "score": score if isinstance(score, (int, float)) and not isinstance(score, bool) else None,
        "max_score": detection.get("maxscore"),
        "confidence": certainty
        if isinstance(certainty, (int, float)) and not isinstance(certainty, bool)
        else None,
        "max_confidence": confidence.get("maxscore") if isinstance(confidence, dict) else None,
        "verdict_flags": {
            name: _flag(detection.get(name)) for name in ("malicious", "suspicious", "clean")
        },
        "signatures": _signatures(analysis),
        "ips": list(dict.fromkeys(ips))[:_LIMIT],
        "domains": list(dict.fromkeys(domains))[:_LIMIT],
        "urls": list(dict.fromkeys(urls))[:_LIMIT],
        "hashes": list(dict.fromkeys(bad["hashes"]))[:_LIMIT],
        "iocs": {key: list(dict.fromkeys(values))[:_LIMIT] for key, values in bad.items()},
        "screenshot_count": 0,
        "system": str(analysis.get("system") or "")[:300],
        "product": str(analysis.get("product") or "")[:64],
        "analysed_url": str(analysis.get("url") or "")[:2000],
        "started": f"{analysis.get('startdate') or ''} {analysis.get('starttime') or ''}".strip(),
    }


def report_summary(document: Any) -> dict[str, Any]:
    """Score, signatures and contacted infrastructure from the JSON report."""
    structured = _structured(document)
    if structured is not None:
        return structured
    score = _number(_walk(document, frozenset({"score"})))
    confidence = _number(_walk(document, frozenset({"confidence"})))
    screenshot_count = 0
    for value in _walk(document, _SCREENSHOT_KEYS):
        if isinstance(value, list):
            screenshot_count = max(screenshot_count, len(value))
    return {
        "score": score,
        "confidence": confidence,
        "signatures": _signatures(document),
        "ips": _strings(_walk(document, _IP_KEYS), pattern=_IPV4),
        "domains": _strings(_walk(document, _DOMAIN_KEYS)),
        "urls": _strings(_walk(document, _URL_KEYS)),
        "hashes": _strings(_walk(document, _HASH_KEYS), pattern=_SHA256),
        "screenshot_count": screenshot_count,
    }


def ioc_list(body: bytes) -> dict[str, list[str]]:
    """The IOCs a Joe Sandbox IOC download lists, by kind. Empty when the body is not JSON."""
    try:
        document = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {"ips": [], "domains": [], "urls": [], "hashes": []}
    return {
        "ips": _strings(_walk(document, _IP_KEYS), pattern=_IPV4),
        "domains": _strings(_walk(document, _DOMAIN_KEYS)),
        "urls": _strings(_walk(document, _URL_KEYS)),
        "hashes": _strings(_walk(document, _HASH_KEYS), pattern=_SHA256),
    }
