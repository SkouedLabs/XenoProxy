"""Read one finished scan job as nodes and relations for an investigation graph.

The job ran a single analyzer against the node the analyst right-clicked. Its stored
report (normalised summary and raw output) is read here, never the provider again,
so ingesting a scan costs no quota and can be repeated.

The relation names are chosen for a graph a person reads: `resolves_to`,
`nameserver`, `mail_server`, `subdomain`, `registered_with`... The summary field
`hostnames` means something different for each provider (addresses for DNS, name
servers for RDAP, certified names for crt.sh), so it is read per provider rather than
with one meaning.

Nothing here touches the database: `extract` returns a `recap.Graph` keyed
`kind:value_key`, which `investigations.ingest` merges into the stored graph.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from app.core.json_values import as_dict
from app.models.job import Job, ObservableType, PluginKind, ReportStatus
from app.services import recap
from app.services.recap import Graph

# Per provider, how much of a long list becomes nodes. A graph with 200 certificate
# nodes hanging off one domain is unreadable; the full list stays in the job.
MAX_NAMES = 60
MAX_ADDRESSES = 40
MAX_CERTIFICATES = 15
MAX_TAGS = 12

_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_SPF_INCLUDE = re.compile(r"\b(?:include|redirect)[:=]([a-z0-9._-]+)", re.IGNORECASE)
_CAA_VALUE = re.compile(r'^\d+\s+(issue|issuewild)\s+"([^";]*)')

# What `summary.hostnames` means, per provider. None: read elsewhere, skip it here.
_HOSTNAME_RELATION: dict[str, str | None] = {
    "dns": None,
    "crtsh": None,
    "rdap": "nameserver",
    "skouedlabs_rdap": "nameserver",
    "circl_passivedns": "passive_dns",
    "securitytrails": "subdomain",
    "passivetotal": "passive_dns",
}


def key_of(value: str) -> str:
    return value.strip().rstrip(".").lower()


def node_id(kind: str, value: str) -> str:
    return f"{kind}:{key_of(value)}"


def _host(value: object) -> str | None:
    text = str(value).strip().rstrip(".").lower().lstrip("*.")
    return text if _HOST_RE.match(text) else None


def _address(value: object) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _as_list(value: object) -> list[Any]:
    if isinstance(value, list):
        return value
    return [value] if value else []


def _link_name(
    graph: Graph, subject: str | None, value: object, relation: str, plugin: str
) -> None:
    """An address or a host name, whichever the value is, linked to the subject."""
    address = _address(value)
    if address:
        graph.link(subject, graph.node("ip", address, address), relation, plugin)
        return
    host = _host(value)
    if host:
        graph.link(subject, graph.node("domain", host, host), relation, plugin)


def extract(job: Job) -> Graph:
    """Every relation the job's successful analyzer reports, rooted at its observable."""
    graph = Graph()
    root_type = job.observable_type.value
    graph.root = graph.node(root_type, key_of(job.observable_value), job.observable_value)

    for report in job.reports:
        if report.plugin_type is not PluginKind.ANALYZER:
            continue
        summary = as_dict(report.summary_data)
        _record_finding(graph, report.plugin_name, report.status, summary, report.errors)
        if report.status is not ReportStatus.SUCCESS:
            continue
        _add_report(
            graph,
            graph.root,
            job.observable_type,
            report.plugin_name,
            summary,
            as_dict(report.raw_output),
        )
    return graph


def _record_finding(
    graph: Graph,
    plugin: str,
    status: object,
    summary: dict[str, Any],
    errors: str | None,
) -> None:
    """What the scanner concluded about the scanned node, kept in its data."""
    if graph.root is None:
        return
    headline = summary.get("headline")
    findings = graph.nodes[graph.root]["data"].setdefault("findings", {})
    findings[plugin] = {
        "status": str(getattr(status, "value", status)),
        "verdict": summary.get("verdict") or "unknown",
        "score": summary.get("score") if isinstance(summary.get("score"), int) else None,
        "headline": str(headline)[:240] if headline else None,
        "tags": [str(tag)[:64] for tag in _as_list(summary.get("tags"))[:MAX_TAGS]],
        "error": str(errors)[:240] if errors else None,
    }


def _add_report(
    graph: Graph,
    subject: str | None,
    subject_type: ObservableType,
    plugin: str,
    summary: dict[str, Any],
    raw: dict[str, Any],
) -> None:
    extra = as_dict(summary.get("extra"))

    # Ownership, location and exposure read the same for every provider.
    recap._add_location(graph, subject, summary, extra, plugin)
    recap._add_services(graph, subject, summary, plugin)
    recap._add_registration(graph, subject, extra, plugin)

    _add_hostnames(graph, subject, subject_type, plugin, summary)
    _add_dns_records(graph, subject, raw, plugin)
    _add_certificates(graph, subject, plugin, raw, extra)
    _add_network(graph, subject, extra, plugin)
    _add_page(graph, subject, extra, plugin)


def _add_hostnames(
    graph: Graph,
    subject: str | None,
    subject_type: ObservableType,
    plugin: str,
    summary: dict[str, Any],
) -> None:
    if plugin in _HOSTNAME_RELATION:
        relation = _HOSTNAME_RELATION[plugin]
    elif subject_type is ObservableType.IP:
        relation = "hostname"
    else:
        relation = "related_host"
    if relation is None:
        return
    for value in _as_list(summary.get("hostnames"))[:MAX_NAMES]:
        _link_name(graph, subject, value, relation, plugin)


def _add_dns_records(graph: Graph, subject: str | None, raw: dict[str, Any], plugin: str) -> None:
    for name in _as_list(raw.get("ptr"))[:MAX_NAMES]:
        _link_name(graph, subject, name, "reverse_dns", plugin)

    records = raw.get("records")
    if not isinstance(records, dict):
        return
    for address in (_as_list(records.get("A")) + _as_list(records.get("AAAA")))[:MAX_ADDRESSES]:
        _link_name(graph, subject, address, "resolves_to", plugin)
    for server in _as_list(records.get("NS")):
        _link_name(graph, subject, server, "nameserver", plugin)
    for entry in _as_list(records.get("MX")):
        # "10 mx1.example.net."
        parts = str(entry).split()
        if parts:
            _link_name(graph, subject, parts[-1], "mail_server", plugin)
    for target in _as_list(records.get("CNAME")):
        _link_name(graph, subject, target, "alias_of", plugin)
    for text in _as_list(records.get("TXT")):
        for included in _SPF_INCLUDE.findall(str(text)):
            _link_name(graph, subject, included, "spf_include", plugin)
    for entry in _as_list(records.get("CAA")):
        match = _CAA_VALUE.match(str(entry).strip())
        if match and match.group(2):
            _link_name(graph, subject, match.group(2), "caa_allows", plugin)


def _issuer(graph: Graph, name: object) -> str | None:
    label = str(name or "").strip()
    return graph.node("issuer", key_of(label), label) if label else None


def _add_certificates(
    graph: Graph,
    subject: str | None,
    plugin: str,
    raw: dict[str, Any],
    extra: dict[str, Any],
) -> None:
    subject_host = subject.split(":", 1)[1] if subject else ""
    for name in _as_list(raw.get("names"))[:MAX_NAMES]:
        host = _host(name)
        if not host or host == subject_host:
            continue
        relation = "subdomain" if host.endswith(f".{subject_host}") else "certified_with"
        graph.link(subject, graph.node("domain", host, host), relation, plugin)
    for issuer in _as_list(raw.get("issuers")):
        graph.link(subject, _issuer(graph, issuer), "certificate_from", plugin)

    for entry in _as_list(extra.get("certificates"))[:MAX_CERTIFICATES]:
        if not isinstance(entry, dict) or not entry.get("fingerprint"):
            continue
        fingerprint = str(entry["fingerprint"]).lower()
        node = graph.node(
            "certificate",
            fingerprint,
            str(entry.get("subject") or fingerprint[:16]),
            issuer=entry.get("issuer"),
            validity=entry.get("validity"),
        )
        graph.link(subject, node, "presented", plugin)
        graph.link(node, _issuer(graph, entry.get("issuer")), "issued_by", plugin)


def _add_network(graph: Graph, subject: str | None, extra: dict[str, Any], plugin: str) -> None:
    """RDAP for an address: the network block it is allocated from."""
    for block in _as_list(extra.get("cidr")):
        if not isinstance(block, dict):
            continue
        prefix = block.get("v4prefix") or block.get("v6prefix")
        length = block.get("length")
        if prefix and length is not None:
            text = f"{prefix}/{length}"
            graph.link(subject, graph.node("prefix", text, text), "in_prefix", plugin)


def _add_page(graph: Graph, subject: str | None, extra: dict[str, Any], plugin: str) -> None:
    """A page load: where it ended up and what it was called."""
    final_url = extra.get("final_url")
    if not final_url or subject is None:
        return
    title = extra.get("title")
    if title:
        graph.nodes[subject]["data"]["page_title"] = str(title)[:200]
    text = str(final_url).strip()
    if key_of(text) == subject.split(":", 1)[1]:
        return
    graph.link(subject, graph.node("url", key_of(text), text), "loads", plugin)
    host = _host(re.sub(r"^[a-z]+://", "", text).split("/", 1)[0].split(":", 1)[0])
    if host and host != subject.split(":", 1)[1]:
        graph.link(
            graph.node("url", key_of(text), text),
            graph.node("domain", host, host),
            "hosted_on",
            plugin,
        )
