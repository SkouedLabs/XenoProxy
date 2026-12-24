"""API layer: conformance, lifecycles, limits, idempotency, exports, uploads, MCP."""

import hashlib
import hmac
import http.server
import json
import statistics
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from qa import OUT, Api, Check, admin, load, save, sensitive, user, wait_job

SPEC = json.loads((OUT / "static/openapi.json").read_text("utf-8"))
ROUTES = json.loads((OUT / "static/routes.json").read_text("utf-8"))
OPS = [(m.upper(), p, op) for p, item in SPEC["paths"].items() for m, op in item.items()]
# Never called with real data here: they end the session of the account in use.
ENDS_SESSION = {"/api/v1/auth/logout", "/api/v1/auth/legal/refuse"}


def check(id, title, severity="medium", **kw):
    return Check(id, title, "api", severity, **kw)


def fill(path):
    s = load()
    known = {"job_id": s["jobs"]["ip"], "investigation_id": s["case"], "node_id": s["nodes"][0], "plugin_name": "dns",
             "kind": "ip", "root": "default", "name": "legal", "username": "x"}
    for key in __import__("re").findall(r"\{(\w+)\}", path):
        path = path.replace("{%s}" % key, known.get(key, str(uuid.uuid4())))
    return path


def well_formed(r):
    try:
        e = r.json()["error"]
        return bool(e["code"] and e["message"]) and "Traceback" not in r.text
    except Exception:
        return False


@pytest.fixture
def a():
    return user("qa-analyst-a")


@pytest.fixture
def b():
    return user("qa-analyst-b")


def test_api_01():
    with check("API-01", "Route inventory and interactive documentation", "low") as c:
        documented = {(m, p) for m, p, _ in OPS}
        served = {(m, p) for m, p, _ in ROUTES}
        c.expect(not served - documented, f"{len(served)} routes documented", f"undocumented: {sorted(served - documented)}")
        c.expect(not documented - served, "no phantom operation", f"documented, not served: {sorted(documented - served)}")
        for path in ("/docs", "/redoc", "/openapi.json", "/api/docs", "/api/redoc", "/api/openapi.json", "/api/v1/openapi.json"):
            r = Api().http.get(path)
            c.expect(r.status_code == 404, f"{path} 404", f"{path} {r.status_code}")


def test_api_03():
    adm = admin()
    with check("API-03", "Lifecycle of administration resources", "high") as c:
        cases = {
            "groups": ({"name": "qa-tmp", "description": "x"}, {"name": "qa-tmp2", "description": "y"}, "/admin/groups", "/admin/groups"),
            "playbooks": ({"name": "QA tmp", "analyzers": ["dns"], "observable_types": ["domain"]},
                          {"name": "QA tmp2", "analyzers": ["dns"], "observable_types": ["domain"]}, "/admin/playbooks", "/playbooks"),
        }
        for label, (first, second, path, listing) in cases.items():
            r = adm.post(path, first)
            if not c.expect(r.status_code == 201, f"{label} created", f"{label}: {r.status_code} {r.text[:200]}"):
                continue
            id = r.json()["id"]
            c.expect(id in adm.get(listing).text, f"{label} listed")
            r = adm("PUT", f"{path}/{id}", json=second)
            c.expect(r.status_code == 200 and second["name"] in adm.get(listing).text, f"{label} updated", r.text[:200])
            c.expect(adm("DELETE", f"{path}/{id}").status_code == 200 and id not in adm.get(listing).text, f"{label} deleted")
            c.expect(adm("DELETE", f"{path}/{id}").status_code == 404, f"{label}: second deletion 404")
        adm = sensitive()
        r = adm.post("/admin/users", {"username": "qa-tmp-user"})
        uid = r.json()["id"]
        c.expect(adm("PATCH", f"/admin/users/{uid}", json={"display_name": "É 漢"}).json()["display_name"] == "É 漢", "user updated")
        dup = adm.post("/admin/users", {"username": "qa-tmp-user"})
        c.expect(dup.status_code in (409, 422), f"duplicate user refused ({dup.status_code})", f"duplicate user {dup.status_code}")
        c.expect(adm("DELETE", f"/admin/users/{uid}").status_code == 200 and uid not in adm.get("/admin/users").text, "user deleted")


def test_api_04_11():
    """Invalid bodies and parameters on every operation, as administrator."""
    adm = admin()
    bad500, accepted, format_ko, seen = [], [], [], 0
    lenient = []
    schemas = SPEC["components"]["schemas"]

    def call(method, url, **kw):
        # A refused body can close a kept-alive connection; the retry tells a crash from a race.
        try:
            return adm(method, url, **kw)
        except Exception:
            return admin()(method, url, **kw)

    def one(args):
        method, path, op = args
        out = []
        if path in ENDS_SESSION or "/auth/" in path or path.endswith("/events"):
            return out
        ref = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema", {}).get("$ref")
        url = fill(path)
        if ref:
            name = ref.split("/")[-1]
            schema = schemas[name]
            wrong = {k: {"qa": [1]} for k in schema.get("required", [])[:9]}
            for label, kw in (("not an object", {"json": [1, 2]}), ("wrong types", {"json": wrong or {"zz_unknown": 1}}),
                              ("text body", {"content": b"\xff\xfe{", "headers": {"Content-Type": "application/json"}}),
                              ("null bytes", {"json": {k: "\x00" for k in schema.get("required", [])[:9]} or {"zz": "\x00"}})):
                r = call(method, url, **kw)
                out.append((method, path, label, r))
            if schema.get("additionalProperties") is not False:
                lenient.append(name)
        for prm in op.get("parameters", []):
            if prm["in"] == "query":
                for value in ("' OR 1=1--", "-1", "9" * 30, "\x00", "é" * 4000):
                    out.append((method, path, f"?{prm['name']}={value[:12]!r}", call(method, url, params={prm["name"]: value})))
        if "{" in path and method == "GET":
            out.append((method, path, "bad id", call(method, __import__("re").sub(r"\{\w+\}", "%00'--", path))))
        return out

    with ThreadPoolExecutor(8) as pool:
        results = [row for rows in pool.map(one, OPS) for row in rows]
    for method, path, label, r in results:
        seen += 1
        if r.status_code >= 500:
            bad500.append(f"{method} {path} [{label}] {r.status_code}")
        if r.status_code >= 400 and not well_formed(r):
            format_ko.append(f"{method} {path} [{label}] {r.status_code} {r.text[:80]}")
        if r.status_code < 400 and not label.startswith("?"):
            accepted.append(f"{method} {path} [{label}] {r.status_code}")
    (OUT / "api-invalid.json").write_text(json.dumps({"500": bad500, "accepted": accepted, "format": format_ko}, indent=1))
    fail = None
    try:
        with check("API-04", "Invalid input on every operation", expected="4xx in the standard format, never 500") as c:
            c.artifacts.append({"path": "artifacts/api-invalid.json", "label": "Answers to invalid input"})
            c.expect(seen > 300, f"{seen} invalid requests sent")
            c.expect(not bad500, "no 5xx", f"{len(bad500)} answers 5xx: {bad500[:12]}")
            c.expect(not accepted, "none accepted", f"accepted: {accepted[:10]}")
            c.expect(not lenient, "every body refuses unknown fields",
                     f"{len(set(lenient))} body models ignore unknown fields silently: {sorted(set(lenient))}")
    except AssertionError as error:
        fail = error
    with check("API-11", "Standard error format") as c:
        c.expect(not format_ko, f"{seen} answers in the format", f"{len(format_ko)} errors in another format: {format_ko[:8]}")
        for label, r in (("401", Api().get("/jobs")), ("403", user("qa-analyst-a").get("/admin/users")), ("404 route", adm.get("/nothing-here")),
                         ("404 object", adm.get(f"/jobs/{uuid.uuid4()}")), ("405", adm("DELETE", "/jobs")),
                         ("415/422", adm("POST", "/jobs", content=b"a=1", headers={"Content-Type": "text/plain"}))):
            c.expect(well_formed(r) and r.json()["error"].get("request_id"), f"{label}: {r.status_code} standard",
                     f"{label}: {r.status_code} {r.text[:150]}")
    if fail:
        raise fail


def test_api_05(a):
    adm = admin()
    with check("API-05", "Filters and search of the job list") as c:
        everything = []
        page = 1
        while True:
            items = adm.get("/jobs", params={"page": page, "page_size": 50}).json()["items"]
            everything += items
            page += 1
            if not items:
                break
        def ids(**params):
            r = adm.get("/jobs", params={"page_size": 100, **params})
            assert r.status_code == 200, r.text[:200]
            return {j["id"] for j in r.json()["items"]}, r.json()["total"]
        fields = {"status": "status", "verdict": "verdict", "observable_type": "observable_type", "tlp": "tlp", "requested_by": "requested_by_name", "origin": "origin"}
        for param, field in fields.items():
            for value in sorted({j[field] for j in everything if j.get(field)}):
                got, total = ids(**{param: value})
                want = {j["id"] for j in everything if j.get(field) == value}
                c.expect(total == len(want) and got <= want, f"{param}={value}: {total}", f"{param}={value}: got {total}, expected {len(want)}")
        got, total = ids(tag="qa-1")
        c.expect(total == sum("qa-1" in j["tags"] for j in everything), f"tag=qa-1: {total}", f"tag=qa-1: {total}")
        got, total = ids(search="host1")
        c.expect(total == sum("host1" in j["observable_value"] for j in everything), f"search=host1: {total}", f"search=host1: {total}")
        c.expect(ids(search="nothing-like-this")[1] == 0, "empty search: 200, empty list")
        c.expect(ids(search="%")[1] == sum("%" in j["observable_value"] for j in everything), "'%' is a literal, not a wildcard", f"search=% matches {ids(search='%')[1]} jobs")
        c.expect(ids(search="host_1")[1] == 0, "'_' is a literal", f"search=host_1 matches {ids(search='host_1')[1]}")
        c.expect(ids(created_from="2099-01-01T00:00:00Z")[1] == 0, "created_from in the future: empty")
        c.expect(ids(created_to="2099-01-01T00:00:00Z")[1] == len(everything), "created_to in the future: all")
        c.expect(ids(plugin="dns", plugin_status="SUCCESS")[1] > 30, "plugin + plugin_status")


def test_api_06_07(a):
    adm = admin()
    with check("API-06", "Pagination") as c:
        total = adm.get("/jobs").json()["total"]
        seen = []
        size = 7
        for page in range(1, total // size + 2):
            seen += [j["id"] for j in adm.get("/jobs", params={"page": page, "page_size": size}).json()["items"]]
        c.expect(len(seen) == len(set(seen)) == total, f"{total} rows over pages of 7, no duplicate, no gap", f"{len(seen)} rows, {len(set(seen))} distinct, total {total}")
        beyond = adm.get("/jobs", params={"page": 90})
        c.expect(beyond.status_code == 200 and beyond.json()["items"] == [], "beyond the last page: empty")
        for value in (0, -1, 100000):
            for name in ("page_size", "page"):
                if name == "page" and value > 0:
                    continue
                r = adm.get("/jobs", params={name: value})
                c.expect(r.status_code == 422 or r.json().get("page_size", 10**6) <= 200, f"{name}={value}: {r.status_code}", f"{name}={value} accepted")
    with check("API-07", "Sorting") as c:
        up = [j["created_at"] for j in adm.get("/jobs", params={"order": "asc", "page_size": 50}).json()["items"]]
        down = [j["created_at"] for j in adm.get("/jobs", params={"order": "desc", "page_size": 50}).json()["items"]]
        c.expect(up == sorted(up) and down == sorted(down, reverse=True), "both directions on the submission time")
        r = adm.get("/jobs", params={"order": "asc;drop table jobs"})
        c.expect(r.status_code == 422, "injection string 422", str(r.status_code))


def test_api_08(a):
    base = f"/investigations/{load()['case']}"
    with check("API-08", "Boundary values stored and returned unchanged") as c:
        for label, text in {"accents": "Éàü ß", "cjk": "漢字かな", "rtl": "שלום مرحبا", "emoji": "👩‍💻🏴‍☠️", "html": "<b>&amp;</b>", "quotes": "' \" \\ ` ;--",
                            "max title": "t" * 200}.items():
            r = a.post(base + "/notes", {"title": text, "body": text * 3})
            if r.status_code == 201:
                got = next(n for n in a.get(base + "/notes").json() if n["id"] == r.json()["id"])
                c.expect(got["title"] == text and got["body"] == text * 3, f"{label} unchanged", f"{label}: {got['title'][:50]!r}")
                a("DELETE", f"{base}/notes/{r.json()['id']}")
            else:
                c.expect(r.status_code == 422, f"{label} refused 422", f"{label}: {r.status_code}")
        for label, body in {"empty title": {"title": ""}, "blank title": {"title": "   "}, "title too long": {"title": "t" * 5000}, "body too long": {"title": "a", "body": "x" * 1_500_000}}.items():
            r = a.post(base + "/notes", body)
            c.expect(r.status_code in (422, 413), f"{label}: {r.status_code}", f"{label} accepted: {r.status_code}")
            if r.status_code == 201:
                a("DELETE", f"{base}/notes/{r.json()['id']}")
        for coordinate in (1e308, -1e308):
            r = a("PATCH", f"{base}/nodes/{load()['nodes'][0]}", json={"x": coordinate, "y": 0})
            c.expect(r.status_code in (200, 422), f"x={coordinate}: {r.status_code}", f"x={coordinate}: {r.status_code}")
        r = a("PATCH", f"{base}/nodes/{load()['nodes'][0]}", content=b'{"x": NaN, "y": Infinity}', headers={"Content-Type": "application/json"})
        c.expect(r.status_code == 422 or a.get(base + "/graph").status_code == 200, f"NaN/Infinity: {r.status_code}", f"NaN accepted ({r.status_code}) and the graph answers {a.get(base + '/graph').status_code}")
        a("PATCH", f"{base}/nodes/{load()['nodes'][0]}", json={"x": 0, "y": 0})


def test_api_09(a, b):
    with check("API-09", "Idempotency-Key", "critical", expected="One write per key, per user and per route; no answer replayed to somebody else") as c:
        key, body = str(uuid.uuid4()), {"title": "qa-idem"}
        same = {"Idempotency-Key": key}
        first = a.post("/investigations", body, headers=same)
        again = a.post("/investigations", body, headers=same)
        c.expect(first.json()["id"] == again.json()["id"] and again.headers.get("idempotent-replay") == "true", "same key and body: same answer")
        c.expect(a.post("/investigations", {"title": "other"}, headers=same).status_code == 422, "same key, other body: 422")
        other = b.post("/investigations", body, headers=same)
        c.expect(other.status_code == 201 and other.json()["id"] != first.json()["id"], "user B gets their own answer", f"user B, same key and body: {other.status_code}, A's object {other.text[:80]}")
        nobody = Api().post("/investigations", body, headers=same)
        c.expect(nobody.status_code == 401, "no session: 401", f"no session at all: {nobody.status_code}")
        nocsrf = Api()("POST", "/investigations", csrf=False, json=body, headers=same)
        c.expect(nocsrf.status_code in (401, 403), f"without the CSRF header: {nocsrf.status_code}", f"without CSRF header: {nocsrf.status_code}")
        a("DELETE", f"/investigations/{first.json()['id']}")
        b("DELETE", f"/investigations/{other.json()['id']}")
        # An answer that holds a secret is never stored, whoever repeats the request.
        keys = [api.post("/auth/api-keys", {"name": "qa-idem"}, headers=same) for api in (a, a, b)]
        tokens = {r.json().get("token") for r in keys}
        c.expect(len(tokens) == 3 and not any(r.headers.get("idempotent-replay") for r in keys), "an API key answer is never replayed", "an API key answer was replayed")
        for api, r in zip((a, a, b), keys):
            api("DELETE", f"/auth/api-keys/{r.json()['id']}")
        key = str(uuid.uuid4())
        with ThreadPoolExecutor(6) as pool:
            found = list(pool.map(lambda _: a.post("/investigations", {"title": "qa-race"}, headers={"Idempotency-Key": key}), range(6)))
        ids = {r.json()["id"] for r in found if r.status_code == 201}
        c.expect(len(ids) == 1, "six simultaneous requests: one write", f"six simultaneous requests with one key: {len(ids)} objects created")
        for id in ids:
            a("DELETE", f"/investigations/{id}")


def test_api_12(a):
    with check("API-12", "Cache-Control: no-store on authenticated answers", "low") as c:
        wrong = []
        paths = [p for m, p, op in OPS if m == "GET" and p.startswith("/api/v1/") and not p.endswith("/events") and "oidc" not in p]
        def one(p):
            r = admin().get(fill(p))
            return p, r.status_code, r.headers.get("cache-control", "")
        with ThreadPoolExecutor(8) as pool:
            for p, code, cache in pool.map(one, paths):
                if "no-store" not in cache:
                    wrong.append(f"{p} {code} {cache!r}")
        c.expect(not wrong, f"{len(paths)} GET operations", f"without no-store: {wrong}")


def test_api_13(a):
    with check("API-13", "Request limits") as c:
        big = b'{"observable":"' + b"a" * 3_000_000 + b'"}'
        r = a("POST", "/jobs", content=big, headers={"Content-Type": "application/json"})
        c.expect(r.status_code == 413, "3 MB body: 413", str(r.status_code))
        def chunks():
            for i in range(0, len(big), 65536):
                yield big[i:i + 65536]
        r = a("POST", "/jobs", content=chunks(), headers={"Content-Type": "application/json"})
        c.expect(r.status_code == 413, "3 MB chunked: 413", f"3 MB sent chunked (no Content-Length) straight to the API passes the size limit: {r.status_code}")
        edge = Api(a.cookie, base="https://proxy:8443")
        r = edge("POST", "/jobs", content=chunks(), headers={"Content-Type": "application/json"})
        c.expect(r.status_code in (413, 422), f"the same through the proxy: {r.status_code}", f"through the proxy {r.status_code}")
        deep = b'{"observable":' + b"[" * 100000 + b"]" * 100000 + b"}"
        t = time.monotonic()
        r = a("POST", "/jobs", content=deep, headers={"Content-Type": "application/json"})
        c.expect(r.status_code in (400, 413, 422), f"JSON nested 100000 deep: {r.status_code}", f"JSON nested 100000 deep: {r.status_code} {r.text[:120]}")
        r = a.post(f"/investigations/{load()['case']}/nodes/delete", {"node_ids": [str(uuid.uuid4())] * 40000})
        c.expect(r.status_code in (413, 422), f"array of 40000 ids: {r.status_code}", f"array of 40000 ids: {r.status_code}")
        c.expect(time.monotonic() - t < 15, "answers in time")


def test_api_14(a):
    with check("API-14", "Exports of a job") as c:
        job = a.post("/jobs", {"observable": "export.example.com", "analyzers": ["dns"], "tags": ["qa-export"], "tlp": "green"}).json()["id"]
        wait_job(a, job)
        a("PATCH", f"/jobs/{job}/tags", json={"tags": ["=1+1", "<img src=x onerror=alert(1)>"]})
        for fmt, kind in (("json", "application/json"), ("markdown", "text/markdown"), ("html", "text/html")):
            r = a.get(f"/jobs/{job}/export", params={"format": fmt})
            c.expect(r.status_code == 200 and kind in r.headers["content-type"] and "export.example.com" in r.text, f"{fmt}: content", f"{fmt} {r.status_code} {r.headers.get('content-type')}")
            c.expect("attachment" in r.headers.get("content-disposition", ""), f"{fmt}: attachment", f"{fmt}: {r.headers.get('content-disposition')}")
            if fmt == "html":
                c.expect("<img src=x" not in r.text, "HTML export escapes the tag")
        c.expect(a.get(f"/jobs/{job}/export", params={"format": "csv"}).status_code == 422, "no CSV export: formula injection not applicable")
        c.expect(a.get(f"/jobs/{job}/graph/export").status_code == 200, "graph export")


def test_api_15(a):
    with check("API-15", "Uploads", "high") as c:
        def send(name, body, **options):
            return a("POST", "/jobs/file", files={"file": (name, body)}, data={"options": json.dumps({"analyzers": ["file_info"], "tlp": "red", **options})})
        r = send("../../etc/passwd", b"hello qa")
        name = r.json().get("sample", {}).get("first_name") if r.status_code == 201 else ""
        c.expect(r.status_code == 422 or (name and "/" not in name and ".." not in name), f"path in the name: stored as {name!r}", f"path kept: {r.status_code} {name!r}")
        r = send("a\r\nX-Evil: 1.txt", b"hello qa 2")
        c.expect(r.status_code in (201, 422) and "\r" not in str(r.json().get("sample")), f"CR/LF in the name: {r.status_code}")
        c.expect(send("empty.bin", b"").status_code in (400, 422), "empty file refused")
        r = send("evil.svg", b"<svg onload=alert(1)>")
        c.expect(r.status_code == 201, "active content accepted as a sample (it is a malware sandbox)")
        r = send("big.bin", b"\0" * (140 * 1024 * 1024))
        c.expect(r.status_code == 413, "140 MB: 413", f"140 MB: {r.status_code} {r.text[:120]}")
        r = a("POST", "/jobs/file", files={"file": ("x", b"y")}, data={"options": "{not json"})
        c.expect(r.status_code == 422, "invalid options: 422", str(r.status_code))
        served = [p for m, p, _ in OPS if m == "GET" and "sample" in p]
        c.expect(not served, "no route gives a submitted sample back", str(served))


class Receiver(http.server.BaseHTTPRequestHandler):
    got: list = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        Receiver.got.append((dict(self.headers), body))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


def smtp_sink(port, inbox):
    import socket
    server = socket.create_server(("0.0.0.0", port))
    server.settimeout(30)
    def serve():
        try:
            conn, _ = server.accept()
        except OSError:
            return
        f = conn.makefile("rwb")
        f.write(b"220 qa\r\n"); f.flush()
        data = False
        while line := f.readline():
            if data:
                if line == b".\r\n":
                    data = False
                    f.write(b"250 ok\r\n")
                else:
                    inbox.append(line)
            else:
                verb = line[:4].upper()
                inbox.append(line)
                if verb == b"DATA":
                    data = True
                    f.write(b"354 go\r\n")
                elif verb == b"QUIT":
                    f.write(b"221 bye\r\n"); f.flush(); break
                else:
                    f.write(b"250 ok\r\n")
            f.flush()
        conn.close(); server.close()
    threading.Thread(target=serve, daemon=True).start()


def test_vuln_13():
    values = {"host": "qa-runner", "port": 2526, "security": "none", "sender": "xenoproxy@example.com", "timeout": 10}
    with Check("VULN-13", "Header injection", "vuln", "medium") as c:
        inbox = []
        smtp_sink(2526, inbox)
        r = admin().post("/admin/settings/sections/smtp/test", {"values": values, "target": "ops@example.com\r\nBcc: evil@example.com"})
        heads = b"".join(inbox).split(b"\r\n\r\n")[0]
        c.expect(b"\nBcc:" not in heads and not any(l.startswith(b"rcpt TO:<evil") for l in inbox), f"CR/LF in the recipient adds no header ({r.status_code})", "Bcc injected")
        r = Api().get("/auth/oidc/start", params={"next": "/x\r\nX-Evil: 1"}, follow_redirects=False)
        c.expect("x-evil" not in r.headers, "no header from the redirect target")


def test_api_16():
    adm = admin()
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 9099), Receiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    key = "qa-signing-key-0123456789"
    with check("API-16", "Outbound notifications", feature="F-15") as c:
        r = adm("PUT", "/admin/settings/sections/notifications", json={"values": {"enabled": True, "minimum_verdict": "unknown", "webhook_enabled": True, "webhook_url": "http://qa-runner:9099/hook", "webhook_signing_key": key}})
        c.expect(r.status_code == 200, "section saved", r.text[:200])
        c.expect(key not in adm.get("/admin/settings").text, "the signing key is never read back")
        r = adm.post("/admin/settings/sections/notifications/test", {"values": {"webhook_enabled": True, "webhook_url": "http://qa-runner:9099/hook", "webhook_signing_key": key}})
        c.expect(r.status_code == 200 and r.json().get("ok"), "connection test reaches the receiver", r.text[:250])
        if Receiver.got:
            headers, body = Receiver.got[0]
            low = {k.lower(): v for k, v in headers.items()}
            sig, ts = low.get("x-xenoproxy-signature", ""), low.get("x-xenoproxy-timestamp", "")
            wanted = hmac.new(key.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
            c.expect(wanted in sig, "HMAC-SHA256 over timestamp and body verifies", f"signature {sig[:12]}… does not verify")
        Receiver.got.clear()
        job = user("qa-analyst-a").post("/jobs", {"observable": "notify.example.com", "analyzers": ["dns"], "tlp": "green"}).json()["id"]
        wait_job(adm, job)
        time.sleep(6)
        c.expect(any(b"notify.example.com" in body for _, body in Receiver.got), "a finished job triggers the webhook", f"finished job: {len(Receiver.got)} notification(s) received")
        inbox = []
        smtp_sink(2525, inbox)
        values = {"host": "qa-runner", "port": 2525, "security": "none", "sender": "xenoproxy@example.com", "timeout": 10}
        r = adm.post("/admin/settings/sections/smtp/test", {"values": values, "target": "ops@example.com"})
        c.expect(r.json().get("ok"), "test e-mail accepted by the qa mail sink", r.text[:250])
        c.expect(any(b"ops@example.com" in line for line in inbox), "the message arrives")
        adm("PUT", "/admin/settings/sections/notifications", json={"values": {"enabled": False, "webhook_enabled": False}})
    server.shutdown()


def test_api_17(a):
    adm = admin()
    with check("API-17", "MCP servers", "high", feature="F-17") as c:
        def rpc(api, path, method, params=None):
            return api("POST", path, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
        tok_a = a.post("/auth/api-keys", {"name": "qa-mcp"}).json()
        tok_adm = adm.post("/auth/api-keys", {"name": "qa-mcp-adm"}).json()
        A, ADM = Api(token=tok_a["token"]), Api(token=tok_adm["token"])
        for path in ("/mcp", "/mcp/user"):
            r = rpc(ADM, path, "tools/list")
            c.expect(r.status_code in (403, 404), f"{path} off by default: {r.status_code}", f"{path} answers while off: {r.status_code}")
        adm("PUT", "/admin/settings/sections/mcp", json={"values": {"user_enabled": True, "admin_enabled": True, "admin_usernames": ["admin"]}})
        c.expect(rpc(Api(), "/mcp/user", "tools/list").status_code == 401, "anonymous 401")
        r = rpc(A, "/mcp/user", "tools/list")
        names = [t["name"] for t in r.json().get("result", {}).get("tools", [])]
        c.expect(r.status_code == 200 and "submit_scan" in names, f"{len(names)} user tools", r.text[:200])
        c.expect(rpc(A, "/mcp", "tools/list").status_code == 403, "analyst refused on the administration server", str(rpc(A, "/mcp", "tools/list").status_code))
        r = rpc(A, "/mcp/user", "tools/call", {"name": "get_job", "arguments": {"job_id": load()["jobs"]["bulk0"]}})
        b_amber = next(v for k, v in load()["jobs"].items() if k == "bulk3")
        c.expect(r.status_code == 200, "own rights: call answered")
        r = rpc(Api(token=user("qa-analyst-b").post("/auth/api-keys", {"name": "qa-mcp"}).json()["token"]), "/mcp/user", "tools/call", {"name": "get_job", "arguments": {"job_id": load()["jobs"]["amber_a"]}})
        c.expect("amber-canary" not in r.text, "another group's AMBER job is not readable through MCP", r.text[:200])
        r = rpc(ADM, "/mcp", "tools/list")
        tools = r.json().get("result", {}).get("tools", [])
        c.expect(len(tools) > 5, f"{len(tools)} administration tools for the named administrator", r.text[:200])
        destructive = [t["name"] for t in tools if t["name"].startswith(("delete", "remove"))]
        confirm = [t["name"] for t in tools if "confirm" in json.dumps(t.get("inputSchema", {}))]
        c.expect(not destructive or set(destructive) <= set(confirm), f"destructive tools ask for confirm: {destructive}", f"destructive tools without a confirm argument: {sorted(set(destructive) - set(confirm))}")
        adm("PUT", "/admin/settings/sections/mcp", json={"values": {"user_enabled": False, "admin_enabled": False, "admin_usernames": []}})
        adm("DELETE", f"/auth/api-keys/{tok_adm['id']}")


def test_api_18(a):
    with check("API-18", "Response times (20 sequential calls)", "low") as c:
        out = {}
        for path in ("/jobs", "/jobs?search=host", f"/jobs/{load()['jobs']['mixed']}", f"/jobs/{load()['jobs']['mixed']}/recap", "/iocs", "/plugins", "/stats/service", f"/investigations/{load()['case']}/graph"):
            times = []
            for _ in range(20):
                t = time.perf_counter()
                assert a.get(path).status_code == 200, path
                times.append((time.perf_counter() - t) * 1000)
            times.sort()
            out[path.split("/")[1] + "/" + path.split("/")[-1]] = f"median {statistics.median(times):.0f} ms, p95 {times[18]:.0f} ms"
            c.expect(times[18] < 1000, f"{path[:30]}: {statistics.median(times):.0f}/{times[18]:.0f} ms", f"{path}: p95 {times[18]:.0f} ms")
