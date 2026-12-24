"""Schemathesis (positive data) with an analyst's token, and malformed URLs."""

import re
import subprocess
from collections import Counter

from qa import DIRECT, OUT, Check, user


def test_api_04_url():
    a = user("qa-analyst-a")
    with Check("API-04/url", "Malformed URL", "api", "medium", expected="422 in the standard format") as c:
        inv = a.post("/investigations", {"title": "malformed"}).json()["id"]
        for value in ("http://[", "http://[::1", "https://a]b/"):
            for path, body in ((f"/investigations/{inv}/nodes", {"value": value}), (f"/investigations/{inv}/import/preview", {"text": f"example.com\n{value}"}), ("/jobs", {"observable": value})):
                try:
                    code = a.post(path, body).status_code
                except Exception as exc:
                    code = f"connection dropped ({type(exc).__name__})"
                where = path.replace(inv, "{id}")
                c.expect(isinstance(code, int) and code < 500, f"{where} {value!r}: {code}", f"{where} with {value!r}: {code}")


def scanner_key() -> str:
    key = user("qa-analyst-a").post("/auth/api-keys", {"name": "schema check", "days_valid": 1}).json()
    return next(v for v in key.values() if isinstance(v, str) and v.startswith("xenoproxy_") and len(v) > 30)


def test_api_02_schema():
    with Check("API-02", "Schema conformance (Schemathesis, positive data)", "api", "low", expected="Documented status and a body matching the schema") as c:
        out = subprocess.run(
            ["schemathesis", "run", str(OUT / "static/openapi.json"), "--url", DIRECT, "-H", f"Authorization: Bearer {scanner_key()}",
             "--mode", "positive", "-n", "8", "--phases", "examples,coverage,fuzzing", "--checks", "not_a_server_error,status_code_conformance,content_type_conformance,response_schema_conformance",
             "--exclude-path-regex", "logout|/events|/stream|/mcp|/assistant|/auth/password", "--workers", "4", "--continue-on-failure", "--no-color"],
            capture_output=True, text=True, cwd="/tmp", timeout=420)
        text = re.sub(r"xenoproxy_[\w-]+", "xenoproxy_…", out.stdout + out.stderr)
        (OUT / "schemathesis.txt").write_text(text)
        c.artifacts.append({"path": "artifacts/schemathesis.txt", "label": "Schemathesis output"})
        codes = Counter(re.findall(r"Received: (\d+)", text))
        kinds = Counter(re.findall(r"^- (ST\d+ [^\n]+)", text, re.M))
        denied = re.search(r"Authentication failed: (\d+)", text)
        c.oks.append(f"failure kinds {dict(kinds)}; undocumented codes {dict(codes)}; {denied[0] if denied else ''}")
        rest = {k: n for k, n in kinds.items() if "Undocumented status" not in k}
        c.expect(not rest, "every documented body matches its schema and no server error", f"{rest}")
        c.expect(not codes, "every status documented", f"answers not documented in the OpenAPI file (which declares only success and 422, and no security scheme): {dict(codes)}")
