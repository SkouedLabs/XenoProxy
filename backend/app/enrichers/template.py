"""Enrichers written as data: one HTTP request, and how to read its answer.

An administrator declares the request with `{{value}}`, `{{kind}}` and `{{secrets.NAME}}`
placeholders, says where the results are in the answer, and which field names the node.
No code is run. The host is part of the declaration and never comes from a node, and the
request goes through the same outbound checks as every other one.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable
from typing import Any, Literal
from urllib.parse import quote, urlsplit

from defusedxml import ElementTree
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.http_client import HttpResult
from app.enrichers.base import (
    Context,
    Enricher,
    EnricherError,
    check_status,
    clean,
    fetch,
)
from app.models.job import Tlp
from app.services.investigation_scanners import Interaction

PREFIX = "tpl_"
MAX_ITEMS = 200
MAX_BODY = 2_000_000
_PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z0-9_.]+)\s*\}\}")
_NAME = r"^[a-z][a-z0-9_]{0,31}$"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SecretSpec(_Strict):
    name: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,47}$")
    required: bool = True
    description: str = Field("", max_length=240)


class RequestSpec(_Strict):
    method: Literal["GET", "POST"] = "GET"
    url: str = Field(min_length=10, max_length=2048)
    headers: dict[str, str] = Field(default_factory=dict, max_length=20)
    params: dict[str, str] = Field(default_factory=dict, max_length=40)
    body: str = Field("", max_length=20_000)
    timeout: int = Field(30, ge=1, le=120)

    @field_validator("url")
    @classmethod
    def _fixed_host(cls, url: str) -> str:
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("the URL must start with http:// or https://")
        # Otherwise a node's value could choose where the secrets are sent.
        if "{" in parts.netloc or "}" in parts.netloc:
            raise ValueError("the host of the URL cannot be a placeholder")
        if "@" in parts.netloc:
            raise ValueError("credentials belong in a secret, not in the URL")
        return url


class ResponseSpec(_Strict):
    expect: Literal["json", "xml", "text"] = "json"
    # Output field -> dotted path inside one result ("location.country", "tags.0").
    map: dict[str, str] = Field(min_length=1, max_length=40)


class OutputSpec(_Strict):
    kind: str = Field(pattern=_NAME)
    relation: str = Field("related_to", pattern=r"^[a-z][a-z0-9_]{0,63}$")
    # Which mapped field is the node's value. The others are kept as its details.
    value: str = Field(min_length=1, max_length=48)
    is_array: bool = False
    array_path: str = Field("", max_length=240)


class RetrySpec(_Strict):
    max_retries: int = Field(2, ge=0, le=5)
    backoff_factor: float = Field(0.5, ge=0, le=10)
    retry_on_status: list[int] = Field(
        default_factory=lambda: [429, 500, 502, 503, 504], max_length=20
    )


class TemplateSpec(_Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{0,43}$")
    label: str = Field(min_length=1, max_length=80)
    description: str = Field("", max_length=512)
    kinds: list[str] = Field(min_length=1, max_length=20)
    interaction: Literal["passive", "active"] = "passive"
    secrets: list[SecretSpec] = Field(default_factory=list, max_length=10)
    request: RequestSpec
    response: ResponseSpec
    output: OutputSpec
    retry: RetrySpec = Field(default_factory=RetrySpec)

    @model_validator(mode="after")
    def _consistent(self) -> TemplateSpec:
        if any(not re.match(_NAME, kind) for kind in self.kinds):
            raise ValueError("a node kind is lower-case letters, digits and underscores")
        if self.output.value not in self.response.map:
            raise ValueError("the output value must be one of the mapped fields")
        if any(not re.match(r"^[a-z][a-z0-9_]{0,47}$", field) for field in self.response.map):
            raise ValueError("a mapped field is lower-case letters, digits and underscores")
        if "findings" in self.response.map:
            raise ValueError("'findings' is reserved")
        known = {"value", "kind"} | {f"secrets.{secret.name}" for secret in self.secrets}
        request = self.request
        for text in (
            request.url,
            request.body,
            *request.headers.values(),
            *request.params.values(),
        ):
            for name in _PLACEHOLDER.findall(text):
                if name not in known:
                    raise ValueError(f"unknown placeholder '{name}'")
        return self

    @property
    def host(self) -> str:
        return urlsplit(self.request.url).netloc.lower()


# --------------------------------------------------------------------------
# Running one
# --------------------------------------------------------------------------


def _fill(text: str, values: dict[str, str], encode: Callable[[str], str] = str) -> str:
    return _PLACEHOLDER.sub(lambda found: encode(values.get(found.group(1), "")), text)


def _in_json(value: str) -> str:
    return json.dumps(value)[1:-1]


def dig(data: Any, path: str) -> Any:
    """Follow a dotted path through objects and lists. None when it leads nowhere."""
    for part in [p for p in path.split(".") if p]:
        if isinstance(data, dict):
            data = data.get(part)
        elif isinstance(data, list) and part.isdigit():
            data = data[int(part)] if int(part) < len(data) else None
        else:
            return None
    return data


def _xml(element: Any) -> Any:
    """An element as nested dicts: attributes, then children, a repeated tag as a list."""
    out: dict[str, Any] = {name.rsplit("}", 1)[-1]: v for name, v in element.attrib.items()}
    for child in element:
        name, value = str(child.tag).rsplit("}", 1)[-1], _xml(child)
        if name not in out:
            out[name] = value
        elif isinstance(out[name], list):
            out[name].append(value)
        else:
            out[name] = [out[name], value]
    text = (element.text or "").strip()
    if not out:
        return text
    if text:
        out["text"] = text
    return out


def parse(spec: TemplateSpec, answer: HttpResult) -> Any:
    expect = spec.response.expect
    if expect == "json":
        if answer.json_body is None:
            raise EnricherError(f"{spec.host} did not answer JSON")
        return answer.json_body
    text = answer.text or ""
    if len(text) > MAX_BODY:
        raise EnricherError(f"{spec.host} answered more than {MAX_BODY // 1_000_000} MB")
    if expect == "text":
        # One result per line, read as `line`; or the whole answer, read as `text`.
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        return {"text": text.strip(), "lines": [{"line": line} for line in lines]}
    try:
        return _xml(ElementTree.fromstring(text))
    except Exception as exc:
        raise EnricherError(f"{spec.host} did not answer valid XML") from exc


async def request(spec: TemplateSpec, secrets: dict[str, str], kind: str, value: str) -> HttpResult:
    values = {
        "value": clean(value),
        "kind": kind,
        **{f"secrets.{name}": text for name, text in secrets.items()},
    }
    asked = spec.request
    body = _fill(asked.body, values, _in_json if asked.body.lstrip()[:1] in ("{", "[") else str)
    headers = {name: _fill(text, values) for name, text in asked.headers.items()}
    if body and not any(name.lower() == "content-type" for name in headers):
        headers["Content-Type"] = (
            "application/json" if body.lstrip()[:1] in ("{", "[") else "text/plain"
        )
    kwargs: dict[str, Any] = {"headers": headers}
    if asked.params:
        kwargs["params"] = {name: _fill(text, values) for name, text in asked.params.items()}
    if asked.method == "POST" and body:
        kwargs["content"] = body.encode()
    url = _fill(asked.url, values, lambda text: quote(text, safe=""))
    attempt = 0
    while True:
        answer = await fetch(url, method=asked.method, timeout=asked.timeout, **kwargs)
        if (
            answer.status_code not in spec.retry.retry_on_status
            or attempt >= spec.retry.max_retries
        ):
            return answer
        await asyncio.sleep(min(spec.retry.backoff_factor * 2**attempt, 20))
        attempt += 1


def read(spec: TemplateSpec, data: Any) -> tuple[list[dict[str, Any]], int]:
    """The mapped results of an answer, and how many it held before the limit."""
    found = dig(data, spec.output.array_path)
    items = found if spec.output.is_array and isinstance(found, list) else [found]
    mapped = []
    for item in items[:MAX_ITEMS]:
        # A bare list of names has no field to map: "." is the item itself.
        fields = {
            field: item if path == "." else dig(item, path)
            for field, path in spec.response.map.items()
        }
        if clean(fields.get(spec.output.value)):
            mapped.append(fields)
    return mapped, len(items)


def _details(fields: dict[str, Any], skip: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for field, value in fields.items():
        if isinstance(value, list):
            value = ", ".join(clean(v) for v in value[:20] if clean(v))
        if field != skip and clean(value):
            out[field] = clean(value)
    return out


def enricher_of(spec: TemplateSpec, secrets: dict[str, str]) -> Enricher:
    """The declaration as an enricher, run and refused like the built-in ones."""

    async def run(ctx: Context) -> None:
        answer = await request(spec, secrets, ctx.kind, ctx.value)
        if answer.status_code == 404:
            ctx.headline = f"{spec.host} knows nothing about it"
            return
        check_status(spec.request.url, answer)
        results, total = read(spec, parse(spec, answer))
        for fields in results:
            node = ctx.add(spec.output.kind, fields[spec.output.value], spec.output.relation)
            if node is not None:
                ctx.graph.nodes[node]["data"].update(_details(fields, spec.output.value))
        ctx.headline = f"{len(results)} result(s)" + (
            f", {MAX_ITEMS} read of {total}" if total > MAX_ITEMS else ""
        )

    absent = [s.name for s in spec.secrets if s.required and not secrets.get(s.name)]
    return Enricher(
        name=PREFIX + spec.name,
        label=spec.label,
        description=spec.description or f"Declared enricher: {spec.host}",
        kinds=frozenset(spec.kinds),
        interaction=Interaction(spec.interaction),
        max_tlp=Tlp.AMBER,
        run=run,
        refusal=f"Missing secret: {', '.join(absent)}." if absent else None,
    )
