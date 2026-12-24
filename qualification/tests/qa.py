"""Shared helpers of the qualification harness: HTTP client, state, records."""

from __future__ import annotations

import json
import os
import random
import re
import time
from pathlib import Path
from typing import Any

import httpx
import pyotp

DIRECT = "http://api:8000"
EDGE = "https://proxy:8443"
CA = "/qa/ca/ca.crt"
RUN = os.environ["QA_RUN_ID"]
OUT = Path("/qa/reports") / RUN / "artifacts"
RECORDS = OUT / "records"
STATE = Path("/tmp/qa-state.json")
ADMIN_PASSWORD = os.environ["XENOPROXY_ADMIN_PASSWORD"]
USER_PASSWORD = os.environ["QA_USER_PASSWORD"]


def load() -> dict[str, Any]:
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(**values: Any) -> dict[str, Any]:
    state = load() | values
    STATE.write_text(json.dumps(state))
    return state


def mask(text: object) -> str:
    """Keep the first four characters of anything that looks like a credential."""
    value = str(text)
    for secret in (ADMIN_PASSWORD, USER_PASSWORD, os.environ.get("QA_CLIENT_SECRET", ""),
                   os.environ.get("QA_LDAP_ADMIN_PASSWORD", ""), os.environ.get("QA_LDAP_BIND_PASSWORD", "")):
        if secret:
            value = value.replace(secret, secret[:4] + "…")
    value = re.sub(r"(xenoproxy_)[A-Za-z0-9_\-]{6,}", r"\1…", value)
    value = re.sub(r"(__Host-[a-z\-]+=)([^;\s]{4})[^;\s]+", r"\1\2…", value)
    return re.sub(r"\beyJ[A-Za-z0-9_\-.]{10,}", "eyJ…", value)


class Api:
    """One client. Direct calls stand for distinct clients through X-Forwarded-For."""

    def __init__(self, cookie: str | None = None, token: str | None = None, *,
                 base: str = DIRECT, ip: str | None = None) -> None:
        self.cookie, self.token, self.base, self.ip = cookie, token, base, ip
        self.http = httpx.Client(base_url=base, verify=CA if base == EDGE else True, timeout=40)

    def __call__(self, method: str, path: str, *, csrf: bool = True,
                 headers: dict[str, str] | None = None, **kw: Any) -> httpx.Response:
        sent = {"X-Requested-With": "XMLHttpRequest"} if csrf else {}
        if self.base == DIRECT:
            sent["X-Forwarded-For"] = self.ip or f"198.18.{random.randrange(256)}.{random.randrange(1, 255)}"
        if self.cookie:
            sent["Cookie"] = f"__Host-session={self.cookie}"
        if self.token:
            sent["Authorization"] = f"Bearer {self.token}"
        self.http.cookies.clear()
        if not path.startswith("/api/"):
            path = "/api/v1" + path
        return self.http.request(method, path, headers=sent | (headers or {}), **kw)

    def get(self, path: str, **kw: Any) -> httpx.Response:
        return self("GET", path, **kw)

    def post(self, path: str, json: Any = None, **kw: Any) -> httpx.Response:
        return self("POST", path, json=json, **kw) if json is not None else self("POST", path, **kw)


def cookie_of(response: httpx.Response) -> str | None:
    for header in response.headers.get_list("set-cookie"):
        match = re.match(r"__Host-session=([^;]*)", header)
        if match and match[1].strip('"'):
            return match[1]
    return None


def login(username: str, password: str, *, secret: str | None = None, base: str = DIRECT) -> tuple[Api, httpx.Response]:
    api = Api(base=base)
    response = api.post("/auth/login", {"username": username, "password": password})
    if response.status_code == 200 and response.json()["mfa_required"] and secret:
        challenge = response.json()["challenge_token"]
        for _ in range(4):
            response = api.post("/auth/login/mfa", {"challenge_token": challenge, "code": fresh_code(secret)})
            if response.status_code == 200:
                break
            time.sleep(2)
    api.cookie = cookie_of(response)
    return api, response


def fresh_code(secret: str) -> str:
    """A code not used yet: the product refuses a replay inside its window."""
    marker = Path("/tmp") / ("totp-" + str(abs(hash(secret)) if False else secret[:6]))
    totp = pyotp.TOTP(secret)
    while True:
        counter = int(time.time()) // 30
        if not marker.exists() or int(marker.read_text()) < counter:
            marker.write_text(str(counter))
            return totp.at(counter * 30)
        time.sleep(1)


def admin() -> Api:
    return Api(load()["admin_cookie"])


def sensitive() -> Api:
    """The administrator, just after proving who they are again."""
    api = admin()
    response = api.post("/auth/confirm", {"password": load()["admin_password"]})
    if response.status_code >= 300:
        raise RuntimeError(f"confirmation refused: {response.status_code} {response.text[:200]}")
    return api


def user(name: str) -> Api:
    return Api(load()["users"][name]["cookie"])


class Check:
    """Collects expectations for one catalogue check and writes its record."""

    def __init__(self, id: str, title: str, category: str, severity: str = "medium", *,
                 feature: str = "", criterion: str = "", expected: str = "", steps: str = "") -> None:
        self.data: dict[str, Any] = dict(id=id, title=title, category=category, severity=severity,
                                         feature=feature, criterion=criterion, expected=expected, steps=steps)
        self.fails: list[str] = []
        self.oks: list[str] = []
        self.artifacts: list[dict[str, str]] = []
        self.reason = ""

    def expect(self, condition: object, ok: str, bad: str | None = None) -> bool:
        (self.oks if condition else self.fails).append(mask(ok if condition else (bad or "NOT: " + ok)))
        return bool(condition)

    def skip(self, reason: str, status: str = "skipped") -> None:
        self.reason, self.data["status"] = reason, status

    def __enter__(self) -> Check:
        self.start = time.monotonic()
        return self

    def __exit__(self, kind: Any, error: Any, trace: Any) -> None:
        data = self.data
        data["duration_ms"] = int((time.monotonic() - self.start) * 1000)
        if kind is not None:
            data["status"], self.reason = "blocked", f"harness error: {kind.__name__}: {mask(error)[:300]}"
        data.setdefault("status", "fail" if self.fails else "pass")
        data["actual"] = "; ".join(self.fails or self.oks)[:1500]
        data["evidence"] = "\n".join([*("FAIL " + f for f in self.fails), *("ok   " + o for o in self.oks)])[:6000]
        data["reason"], data["artifacts"] = self.reason, self.artifacts
        RECORDS.mkdir(parents=True, exist_ok=True)
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", data["id"])
        (RECORDS / f"{name}.json").write_text(json.dumps(data, ensure_ascii=False, indent=1), "utf-8")
        if kind is None and data["status"] == "fail":
            raise AssertionError("; ".join(self.fails)[:1500])


def wait_job(api: Api, job_id: str, seconds: int = 60) -> dict[str, Any]:
    end = time.monotonic() + seconds
    while True:
        job = api.get(f"/jobs/{job_id}").json()
        if job.get("status") not in ("PENDING", "RUNNING") or time.monotonic() > end:
            return job
        time.sleep(0.5)
