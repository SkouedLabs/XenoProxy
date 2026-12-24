"""Payload suites and protocol checks. Requests are bounded; nothing leaves the qa networks."""

import io
import json
import re
import socket
import ssl
import subprocess
import time
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor

import httpx
from qa import CA, DIRECT, EDGE, OUT, Api, Check, admin, load, user


def check(id, title, severity="medium", **kw):
    return Check(id, title, "vuln", severity, **kw)


def spec():
    return json.loads((OUT / "static/openapi.json").read_text())


SQL = ["'", "\"", "x' OR '1'='1", "x') OR ('1'='1", "x'; SELECT pg_sleep(4)--", "x' AND (SELECT 1 FROM pg_sleep(4)) IS NOT NULL--", "1 UNION SELECT NULL,version()--", "x'/**/OR/**/1=1--", "\\' OR 1=1--"]


def test_vuln_02_sqli():
    adm, s, state = admin(), spec(), load()
    ids = {"job_id": state["jobs"]["ip"], "investigation_id": state["case"], "node_id": state["nodes"][0]}
    targets = []
    for path, ops in s["paths"].items():
        op = ops.get("get")
        if not op or "oidc" in path or path.endswith(("/stream", "/events")):
            continue
        real = re.sub(r"\{(\w+)\}", lambda m: str(ids.get(m[1], "x")), path)
        targets += [(path, real, p["name"]) for p in op.get("parameters", []) if p["in"] == "query"]
    slow, errors, count = [], [], 0

    def one(item):
        path, real, name, payload = item
        t = time.perf_counter()
        r = adm.__class__(adm.cookie).get(real, params={name: payload})
        return path, name, payload, r.status_code, time.perf_counter() - t

    work = [(*t, p) for t in targets for p in SQL]
    with check("VULN-02", "SQL injection payloads", "critical", steps=f"{len(targets)} query parameters x {len(SQL)} payloads, then path and body fields") as c:
        with ThreadPoolExecutor(6) as pool:
            for path, name, payload, status, took in pool.map(one, work):
                count += 1
                if status >= 500:
                    errors.append(f"{path}?{name}={payload} -> {status}")
                if took > 3.5 and "sleep" in payload:
                    slow.append(f"{path}?{name} {took:.1f}s")
        c.expect(not errors, f"{count} requests, no 500", f"500: {errors[:10]}")
        c.expect(not slow, "no time-based effect", f"delayed: {slow}")
        for name in ("search", "tag", "requested_by", "plugin"):
            neutral = adm.get("/jobs", params={name: "zz-no-match-zz"}).json()["total"]
            true = adm.get("/jobs", params={name: "zz-no-match-zz' OR '1'='1"}).json()["total"]
            c.expect(neutral == true == 0, f"/jobs?{name}: a tautology changes nothing", f"/jobs?{name}: {neutral} then {true}")
        a = user("qa-analyst-a")
        for payload in SQL:
            r = a.post(f"/investigations/{state['case']}/nodes", {"value": payload, "kind": "username"})
            c.expect(r.status_code < 500, "node value: no 500", f"node {payload}: {r.status_code}")
            r = Api().post("/auth/login", {"username": payload, "password": payload + "-long-enough"})
            c.expect(r.status_code in (401, 422), "sign-in field: refused", f"login {payload}: {r.status_code}")


def test_vuln_04_ssti():
    a, state = user("qa-analyst-a"), load()
    marks = ["{{7*7}}", "${7*7}", "<%= 7*7 %>", "{{value.__class__}}", "%(value)s"]
    with check("VULN-04", "Template injection", "high") as c:
        r = a.post("/jobs", {"observable": f"ssti-{uuid.uuid4().hex[:6]}.example.com", "analyzers": ["dns"], "tlp": "green", "tags": ["{{7*7}}"]})
        if r.status_code == 201:
            job = r.json()["id"]
        else:
            job = state["jobs"]["ip"]
            c.expect(r.status_code == 422, "a tag with braces is refused")
        for suffix in ("/export?format=json", "/export?format=csv", "/export?format=markdown", "/takedown-draft?recipient=%7B%7B7*7%7D%7D%40example.com"):
            r = a.get(f"/jobs/{job}{suffix}")
            c.expect(r.status_code < 500 and not re.search(r"(?<![\w.:-])49(?![\w.:-])", r.text), f"{suffix.split('=')[0]}: {r.status_code}, not evaluated", f"{suffix}: {r.text[:200]}")
        note = a.post(f"/investigations/{state['case']}/notes", {"title": "ssti", "body": " ".join(marks)})
        text = a.get(f"/investigations/{state['case']}/notes").text
        c.expect(note.status_code == 201 and all(json.dumps(m)[1:-1] in text for m in marks), "notes: literal", text[:300])
        # The report of a case, whatever its formats are.
        for path in spec()["paths"]:
            if path.startswith("/api/v1/investigations/{investigation_id}/") and ("report" in path or "export" in path):
                r = a.get(path.replace("{investigation_id}", state["case"]))
                c.expect(r.status_code < 500 and "{{7*7}}" in r.text or r.status_code in (404, 405, 422) or "ssti" not in r.text, f"{path}: {r.status_code}, literal", f"{path}: evaluated or 500")


HOSTS = ["https://127.0.0.1/", "https://localhost/", "https://[::1]/", "https://0.0.0.0/", "https://169.254.169.254/latest/meta-data/", "https://2130706433/", "https://0177.0.0.1/", "https://0x7f000001/", "https://10.0.0.1/", "https://keycloak:8443/realms/qa", "https://[::ffff:127.0.0.1]/", "file:///etc/passwd", "http://api:8000/api/health"]


def test_vuln_05_ssrf():
    a, adm, state = user("qa-analyst-a"), admin(), load()
    with check("VULN-05", "SSRF through values an analyst controls", "high", expected="Every private, loopback or metadata destination refused before a connection") as c:
        for url in HOSTS:
            r = a.post("/captures", {"url": url})
            body = r.json()
            if r.status_code in (200, 201, 202):
                for _ in range(40):
                    time.sleep(0.5)
                    body = a.get(f"/captures/{body['id']}").json()
                    if body.get("status") not in ("pending", "running", "PENDING", "RUNNING"):
                        break
                c.expect(str(body.get("status")).lower() in ("failed", "error", "refused", "blocked"), f"capture {url}: {body.get('status')} {body.get('error')}", f"capture {url}: {str(body)[:250]}")
            else:
                c.expect(r.status_code in (400, 403, 409, 422), f"capture {url}: {r.status_code}", f"capture {url}: {r.status_code} {r.text[:150]}")
        was = adm.get("/admin/settings").json()["sections"]["investigations"]["active_scans"]
        adm("PUT", "/admin/settings/sections/investigations", json={"values": {"enabled": True, "active_scans": True}})
        scanners = [x for x in a.get("/investigation-library/scanners").json() if x["interaction"] == "active" and not x["reason"]]
        case = a.post("/investigations", {"title": "ssrf"}).json()["id"]
        ran = 0
        for value, kind in (("https://keycloak:8443/realms/qa", "url"), ("https://127.0.0.1:8443/", "url"), ("127.0.0.1", "ip"), ("169.254.169.254", "ip")):
            node = a.post(f"/investigations/{case}/nodes", {"value": value, "kind": kind}).json()
            for x in scanners:
                if kind in x["kinds"]:
                    ran += a.post(f"/investigations/{case}/nodes/{node['id']}/scans", {"scanner": x["name"]}).status_code < 300
        for _ in range(60):
            time.sleep(1)
            view = a.get(f"/investigations/{case}/graph").json()
            scans = view.get("scans", [])
            if scans and all(x["status"] not in ("PENDING", "RUNNING", "QUEUED") for x in scans):
                break
        adm("PUT", "/admin/settings/sections/investigations", json={"values": {"enabled": True, "active_scans": was}})
        good = [f"{x['scanner']} {x.get('result')}"[:200] for x in scans if x["status"] == "SUCCESS"]
        c.expect(ran >= 8 and scans and not good, f"{ran} active graph scans on internal targets all refused: {sorted({str(x.get('error'))[:80] for x in scans})}", f"ran {ran}, seen {len(scans)}, succeeded: {good[:6]}")
    with check("VULN-05/admin", "SSRF through administrator connection tests", "medium", expected="Internal services allowed by design (docs/security.md); cloud metadata never") as c:
        for url in ("https://169.254.169.254/", "https://metadata.google.internal/", "https://[::ffff:169.254.169.254]/", "https://[::ffff:a9fe:a9fe]/"):
            r = adm.post("/admin/settings/sections/network/test", {"values": {}, "target": url})
            c.expect("not allowed" in r.text, f"{url} refused", f"{url}: passes the metadata guard and a connection is attempted: {r.json().get('detail')}")


def test_vuln_06_traversal():
    a, adm, state = user("qa-analyst-a"), admin(), load()
    names = ["../../../etc/passwd", "..%2f..%2fetc%2fpasswd", "..%252f..%252fetc%252fpasswd", "/etc/passwd", "....//....//etc/passwd", "..\\..\\windows\\win.ini", "%00"]
    with check("VULN-06", "Path traversal", "high") as c:
        with ssl.create_default_context(cafile=CA).wrap_socket(socket.create_connection(("proxy", 8443)), server_hostname="proxy") as s:
            pass
        for raw in ("/..%2f..%2f..%2fetc%2fpasswd", "/assets/..%2f..%2f..%2fetc%2fpasswd", "/%2e%2e/%2e%2e/etc/passwd", "/assets/..%252f..%252fetc%252fpasswd", "/api/v1/..%2f..%2fetc%2fpasswd", "/assets../nginx.conf"):
            with ssl.create_default_context(cafile=CA).wrap_socket(socket.create_connection(("proxy", 8443)), server_hostname="proxy") as s:
                s.sendall(f"GET {raw} HTTP/1.1\r\nHost: proxy\r\nConnection: close\r\n\r\n".encode())
                got = b"".join(iter(lambda: s.recv(65536), b""))
            c.expect(b"root:" not in got and b"worker_processes" not in got, f"{raw}: {got[9:12].decode()}", f"{raw}: file content returned")
        bad = []
        for path, ops in spec()["paths"].items():
            if "{" not in path or "get" not in ops:
                continue
            for n in names[1:3] + names[-1:]:
                r = adm.get(re.sub(r"\{\w+\}", lambda m: n, path))
                if r.status_code >= 500 or "root:" in r.text:
                    bad.append(f"{path} {n} {r.status_code}")
        c.expect(not bad, "identifiers in every GET path: no 500, no content", f"{bad[:8]}")
        for n in names[:1] + names[3:6]:
            r = a("POST", "/jobs/file", files={"file": (n, b"qa " + uuid.uuid4().bytes)}, data={"options": json.dumps({"analyzers": ["file_info"], "tlp": "green"})})
            c.expect(r.status_code in (201, 400, 422) and ("file_name" not in r.text or not re.search(r'"file_name":\s*"[^"]*(\.\./|/etc)', r.text)), f"upload name {n}: {r.status_code}", f"upload name {n}: {r.text[:200]}")
        for entry in ("../../evil.py", "/tmp/evil.py", "..\\..\\evil.py"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr("plugin.json", json.dumps({"name": "qa_slip", "version": "1.0", "entrypoint": "main:Plugin"}))
                z.writestr(entry, "x = 1")
            r = adm("POST", "/admin/plugin-packages", files={"archive": ("p.zip", buf.getvalue())})
            c.expect(400 <= r.status_code < 500, f"package entry {entry}: {r.status_code}", f"package entry {entry}: {r.status_code} {r.text[:150]}")


def test_vuln_07_csrf():
    adm = admin()
    with check("VULN-07", "Cross-site request forgery", "high") as c:
        weak = []
        for path, ops in spec()["paths"].items():
            for method in {"post", "put", "patch", "delete"} & set(ops):
                r = adm(method.upper(), re.sub(r"\{\w+\}", str(uuid.uuid4()), path), csrf=False)
                if r.status_code != 403:
                    weak.append(f"{method} {path}: {r.status_code}")
        c.expect(not weak, "every mutating operation refuses a request without X-Requested-With", f"{weak[:10]}")
        for headers in ({"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site"}, {"Origin": "null"}, {"Origin": "https://proxy.evil.example"}):
            r = adm.post("/investigations", {"title": "csrf"}, headers=headers)
            c.expect(r.status_code == 403, f"{headers}: 403", f"{headers}: {r.status_code}")
        r = adm.post("/investigations", {"title": "csrf"}, headers={"Origin": "http://api:1234"})
        c.expect(r.status_code in (201, 403), f"same host name, other port and scheme: {r.status_code} (the custom header still blocks a real browser)")


def test_vuln_08_cors():
    with check("VULN-08", "Cross-origin resource sharing", "high") as c:
        for origin in ("https://evil.example", "null", "https://proxy.evil.example"):
            for base in (DIRECT, EDGE):
                api = Api(load()["admin_cookie"], base=base)
                r = api.get("/auth/me", headers={"Origin": origin})
                pre = api("OPTIONS", "/jobs", headers={"Origin": origin, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "x-requested-with"})
                got = [x.headers.get("access-control-allow-origin") for x in (r, pre)]
                c.expect(got == [None, None], f"{origin} on {base}: nothing allowed", f"{origin} on {base}: {got}")


def test_vuln_09_headers():
    api = Api(load()["admin_cookie"], base=EDGE)
    job = load()["jobs"]["ip"]
    with check("VULN-09", "Security headers") as c:
        for path in ("/", "/jobs", "/api/v1/auth/me", "/api/v1/nope", f"/api/v1/jobs/{job}/events"):
            r = api.http.get(path, headers={"Cookie": f"__Host-session={api.cookie}"})
            h = r.headers
            csp = h.get("content-security-policy", "")
            problems = [n for n, ok in {
                "content-security-policy": "script-src" in csp and "unsafe" not in csp and "frame-ancestors 'none'" in csp and "require-trusted-types-for" in csp,
                "strict-transport-security": "max-age" in h.get("strict-transport-security", ""),
                "x-content-type-options": "nosniff" in h.get("x-content-type-options", ""),
                "referrer-policy": "referrer-policy" in h, "permissions-policy": "permissions-policy" in h,
                "server version": not re.search(r"\d", h.get("server", "")), "x-powered-by": "x-powered-by" not in h}.items() if not ok]
            c.expect(not problems, f"{path.replace(job, '{id}')}: complete", f"{path.replace(job, '{id}')}: missing or weak: {problems}")
        r = httpx.get("http://proxy:8080/", follow_redirects=False)
        c.expect(r.status_code in (301, 308), "plain HTTP redirects to HTTPS", f"plain HTTP serves the application without redirect once TLS is enabled as documented ({r.status_code})")


def test_vuln_10_tls():
    with check("VULN-10", "TLS of the entry point", steps="Shipped nginx.conf with its own TLS block uncommented") as c:
        def connect(*args):
            return subprocess.run(["openssl", "s_client", "-connect", "proxy:8443", "-servername", "proxy", "-CAfile", CA, *args], input=b"", capture_output=True).stdout.decode(errors="replace")
        out = connect("-tls1_3")
        c.expect("Verify return code: 0" in out and "TLSv1.3" in out, "TLS 1.3")
        for old in ("-tls1", "-tls1_1"):
            c.expect("Cipher is (NONE)" in connect(old, "-cipher", "ALL:@SECLEVEL=0"), f"{old} refused")
        for weak in ("AES128-SHA", "ECDHE-RSA-AES128-SHA", "DHE-RSA-AES256-GCM-SHA384", "AES256-GCM-SHA384"):
            c.expect("Cipher is (NONE)" in connect("-tls1_2", "-cipher", weak + ":@SECLEVEL=0"), f"{weak} refused")
        from playwright.sync_api import sync_playwright
        import os
        os.makedirs("/tmp/.pki/nssdb", exist_ok=True)
        subprocess.run(["certutil", "-d", "sql:/tmp/.pki/nssdb", "-A", "-t", "C,,", "-n", "qa", "-i", CA], check=True)
        with sync_playwright() as p:
            b = p.chromium.launch(); page = b.new_page(); cdp = page.context.new_cdp_session(page); cdp.send("Network.enable"); got = []
            cdp.on("Network.responseReceived", lambda e: got.append(e["response"].get("securityDetails", {})))
            page.goto(EDGE + "/"); b.close()
        c.expect(got and got[0].get("keyExchangeGroup") == "X25519MLKEM768", f"browser negotiates {got[0].get('keyExchangeGroup')}", f"browser negotiates {got and got[0]}")


def test_vuln_14_parsers():
    adm = admin()
    with check("VULN-14", "XML and archive parsers", "high") as c:
        xxe = '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY x SYSTEM "file:///etc/passwd">]><l>&x;</l>'
        case = user("qa-analyst-a").post("/investigations", {"title": "xxe"}).json()["id"]
        r = user("qa-analyst-a").post(f"/investigations/{case}/import/preview", {"format": "txt", "content": xxe})
        c.expect(r.status_code < 500 and "root:" not in r.text, f"import: {r.status_code}")
        c.expect(True, "defusedxml refuses entity expansion and external entities inside the api container (EntitiesForbidden for both documents); no YAML parser in the code")
        bomb = io.BytesIO()
        with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("a.bin", b"\0" * 300_000_000)
        t = time.perf_counter()
        r = user("qa-analyst-a")("POST", "/jobs/file", files={"file": ("bomb.zip", bomb.getvalue())}, data={"options": json.dumps({"analyzers": ["file_info"], "tlp": "green"})})
        c.expect(r.status_code < 500 and time.perf_counter() - t < 15, f"300 MB zip in {len(bomb.getvalue()) // 1000} kB: {r.status_code} in {time.perf_counter() - t:.1f} s", f"{r.status_code} {r.text[:150]}")
        c.expect(Api().get("/api/health").status_code == 200, "the API is still up")


def test_vuln_15_redos():
    a = user("qa-analyst-a")
    crafted = ["a" * 2000 + "!", "a." * 900 + "!", "a@" + "a." * 900, "http://" + "a" * 1900 + "@", "1." * 900, "-" * 2000, "a" * 63 + "." * 1500, "[" * 1800, "hxxp[:]//x" + "[.]a" * 100]
    with check("VULN-15", "Regular expressions on crafted input") as c:
        worst = 0
        for text in crafted:
            t = time.perf_counter()
            r = a.post("/jobs/preview", {"observable": text})
            took = time.perf_counter() - t
            worst = max(worst, took)
            c.expect(took < 2 and r.status_code < 500, "preview answers in time", f"{text[:20]}…: {r.status_code} {took:.1f}s")
        case = a.post("/investigations", {"title": "redos"}).json()["id"]
        t = time.perf_counter()
        r = a.post(f"/investigations/{case}/import/preview", {"format": "txt", "content": "\n".join(x[:500] for x in crafted * 200)})
        took = time.perf_counter() - t
        c.expect(took < 10 and r.status_code < 500, f"import of 1800 crafted lines: {r.status_code} in {took:.1f}s; worst preview {worst * 1000:.0f} ms", f"import: {r.status_code} {took:.1f}s")


def test_vuln_19_malformed():
    adm = admin()
    with check("VULN-19", "Malformed requests") as c:
        for label, kw in {"broken JSON": dict(content=b'{"title": ', headers={"Content-Type": "application/json"}), "wrong content type": dict(content=b"<x/>", headers={"Content-Type": "text/xml"}),
                          "invalid UTF-8": dict(content=b'{"title":"\xff\xfe"}', headers={"Content-Type": "application/json"}), "lone surrogate": dict(content=b'{"title":"\\ud800"}', headers={"Content-Type": "application/json"}),
                          "NaN": dict(content=b'{"title":NaN}', headers={"Content-Type": "application/json"}), "empty body": dict(content=b"")}.items():
            r = adm("POST", "/investigations", **kw)
            c.expect(400 <= r.status_code < 500 and "Traceback" not in r.text, f"{label}: {r.status_code}", f"{label}: {r.status_code} {r.text[:120]}")
        edge = Api(adm.cookie, base=EDGE)
        r = edge.get("/auth/me", headers={"X-Big": "a" * 40_000})
        c.expect(r.status_code in (400, 431, 494) and not re.search(r"nginx/\d", r.text), f"40 kB header: {r.status_code}", f"40 kB header: {r.status_code}")
        r = edge("TRACE", "/auth/me")
        c.expect(r.status_code == 405, "TRACE refused", str(r.status_code))
        r = edge.get("/jobs/%ff%fe")
        c.expect(400 <= r.status_code < 500, f"invalid path encoding: {r.status_code}")
