"""Functional plan: one test per criterion (FUN-F-xx-n)."""

import io
import json
import time
import zipfile
from pathlib import Path

import pytest
from qa import Api, Check, admin, load, sensitive, user, wait_job

CAT = "functional"


def check(number, title, severity="high", **kw):
    feature = "-".join(number.split("-")[:2])
    return Check(f"FUN-{number}", title, CAT, severity, feature=feature,
                 criterion=f"{feature}-AC{number.split('-')[-1]}", **kw)


@pytest.fixture
def a():
    return user("qa-analyst-a")


@pytest.fixture
def b():
    return user("qa-analyst-b")


def make(api, observable, wait=True, **extra):
    response = api.post("/jobs", {"observable": observable, **extra})
    assert response.status_code == 201, response.text[:300]
    return wait_job(api, response.json()["id"]) if wait else response.json()


def test_f01_1(a):
    forms = {"1.1.1[.]1": ("ip", "1.1.1.1"), "2606:4700:4700::1111": ("ip", "2606:4700:4700::1111"),
             "Example.COM.": ("domain", "example.com"), "hxxps://example[.]com/x": ("url", "https://example.com/x"),
             "ftp://example.com/f": ("url", "ftp://example.com/f"), "d41d8cd98f00b204e9800998ecf8427e": ("hash", None),
             "a" * 40: ("hash", None), "b" * 64: ("hash", None), "c" * 128: ("hash", None),
             "someone@example.com": ("generic", None), "AS13335": ("generic", None)}
    with check("F-01-1", "Observables are refanged and classified") as c:
        for raw, (kind, value) in forms.items():
            r = a.post("/jobs/preview", {"value": raw})
            got = r.json()
            c.expect(r.status_code == 200 and got.get("type") == kind and (value is None or got["value"] == value),
                     f"{raw[:30]} -> {kind}", f"{raw[:30]} gave {r.status_code} {got.get('type')} {got.get('value')}")


def test_f01_2(a):
    with check("F-01-2", "Private, loopback and link-local targets are refused") as c:
        for value in ("127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.9", "169.254.169.254", "::1", "fe80::1",
                      "http://127.0.0.1/", "http://169.254.169.254/latest", "http://[::1]/", "::ffff:127.0.0.1", "0.0.0.0"):
            r = a.post("/jobs", {"observable": value, "analyzers": []})
            c.expect(400 <= r.status_code < 500, f"{value} refused {r.status_code}",
                     f"{value} accepted: {r.status_code} {r.text[:120]}")


def test_f02_1(a):
    with check("F-02-1", "Catalogue lists plugins with type and credential state") as c:
        items = a.get("/plugins").json()
        kinds = {p["plugin_type"] for p in items}
        c.expect(kinds == {"analyzer", "connector", "pivot"}, f"kinds {sorted(kinds)}, {len(items)} plugins")
        c.expect(all("configured" in p and "missing_secrets" in p for p in items), "credential state on every plugin")
        shodan = next(p for p in items if p["name"] == "shodan")
        c.expect(not shodan["configured"] and shodan["missing_secrets"], "shodan without a key is reported unconfigured")


def test_f02_2(a):
    named = ("shodan censys virustotal abuseipdb urlscan onyphe ipinfo threatfox malwarebazaar feodotracker urlhaus "
             "circl_hashlookup joesandbox_cloud joesandbox_enterprise dns rdap opencti_export url_to_domain url_to_ip "
             "domain_to_ip").split()
    with check("F-02-2", "Every plugin named in the specification is registered") as c:
        have = {p["name"] for p in a.get("/plugins").json()}
        c.expect(set(named) <= have, "all 20 named plugins registered", f"missing {set(named) - have}")


def test_f02_3():
    with check("F-02-3", "A provider failure fails its own report only") as c:
        job = admin().get(f"/jobs/{load()['jobs']['mixed']}").json()
        states = {r["plugin_name"]: (r["status"], r["errors"]) for r in job["reports"]}
        c.expect(states["dns"][0] == "SUCCESS", "dns report succeeded", str(states))
        c.expect(states["rdap"][0] == "FAILED" and states["rdap"][1], f"rdap FAILED with a reason: {states['rdap'][1]}")
        c.expect(job["status"] == "PARTIAL_FAILURE", "job PARTIAL_FAILURE", job["status"])


def archive(files, symlink=None):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in files.items():
            z.writestr(name, body)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.create_system, info.external_attr = 3, 0o120777 << 16
            z.writestr(info, "/etc/passwd")
    return data.getvalue()


EXAMPLE = Path("/qa/plugin-example/greynoise_community")


def example():
    root = EXAMPLE if EXAMPLE.exists() else next(Path("/qa").rglob("greynoise_community"))
    return {f"greynoise_community/{p.name}": p.read_bytes() for p in root.iterdir() if p.is_file()}


def test_f02_4():
    adm = admin()
    good = example()
    manifest = json.loads(good["greynoise_community/plugin.json"])
    clash = good | {"greynoise_community/plugin.json": json.dumps(manifest | {"name": "dns"}).encode()}
    cases = {"path traversal": archive(good | {"../../evil.py": b"x=1"}), "absolute path": archive(good | {"/etc/evil.py": b"x"}),
             "backslash traversal": archive(good | {"..\\..\\evil.py": b"x"}),
             "symlink": archive(good, "greynoise_community/link.py"),
             "compression bomb": archive(good | {"greynoise_community/big.txt": b"0" * 40_000_000}),
             "forbidden type": archive(good | {"greynoise_community/run.sh": b"#!/bin/sh"}),
             "built-in name": archive(clash), "not a zip": b"hello"}
    with check("F-02-4", "Hostile plugin archives are refused", "critical") as c:
        for name, body in cases.items():
            r = adm.post("/admin/plugin-packages", files={"archive": ("p.zip", body, "application/zip")})
            c.expect(400 <= r.status_code < 500, f"{name}: {r.status_code}", f"{name} accepted {r.status_code} {r.text[:200]}")
        c.expect("dns" not in json.dumps(adm.get("/admin/plugin-packages").json().get("packages", [])), "nothing installed")


def test_f02_5(a):
    adm = admin()
    with check("F-02-5", "A valid plugin package installs, loads and uninstalls") as c:
        r = adm.post("/admin/plugin-packages", files={"archive": ("p.zip", archive(example()), "application/zip")})
        if not c.expect(r.status_code == 201, "install 201", f"{r.status_code} {r.text[:300]}"):
            return
        name = json.loads(example()["greynoise_community/plugin.json"])["name"]
        have = {p["name"]: p for p in a.get("/plugins").json()}
        c.expect(name in have and have[name]["is_custom"], f"{name} in the catalogue as custom")
        r = adm("DELETE", f"/admin/plugin-packages/{name}")
        c.expect(r.status_code == 200, "uninstall 200", r.text[:200])
        c.expect(name not in {p["name"] for p in a.get("/plugins").json()}, "gone from the catalogue")


def test_f03_1(a):
    with check("F-03-1", "Stock playbooks are provisioned as specified", "low") as c:
        items = [p for p in a.get("/playbooks").json() if p["is_builtin"]]
        c.expect(len(items) == 9, "nine provisioned", f"{len(items)} provisioned, the specification says nine")
        c.expect(all(not p["enabled"] for p in items if p["pivots"]), "pivot playbooks disabled")
        c.expect(not any(p["connectors"] for p in items), "none names a connector")


def test_f03_2(a):
    adm = admin()
    body = {"name": "QA playbook é", "observable_types": ["domain"], "analyzers": ["dns"], "tlp": "green"}
    with check("F-03-2", "Playbook lifecycle; built-in ones cannot be deleted") as c:
        r = adm.post("/admin/playbooks", body)
        c.expect(r.status_code == 201, "created", r.text[:200])
        pid = r.json()["id"]
        r = adm("PUT", f"/admin/playbooks/{pid}", json=body | {"description": "changed"})
        c.expect(r.status_code == 200 and r.json()["description"] == "changed", "updated")
        job = make(a, "playbook.example.com", playbook="QA playbook é")
        c.expect([x["plugin_name"] for x in job["reports"]] == ["dns"], "runs through a job")
        c.expect(adm("DELETE", f"/admin/playbooks/{pid}").status_code == 200, "deleted")
        c.expect(pid not in {p["id"] for p in a.get("/playbooks").json()}, "no longer listed")
        built = next(p for p in a.get("/playbooks").json() if p["is_builtin"])
        r = adm("DELETE", f"/admin/playbooks/{built['id']}")
        c.expect(400 <= r.status_code < 500, f"built-in deletion refused {r.status_code}")
        c.expect(built["id"] in {p["id"] for p in a.get("/playbooks").json()}, "built-in still there")


def test_f04_1(a):
    with check("F-04-1", "A user cannot override a non-overridable option") as c:
        r = a("PUT", "/me/plugin-config/opencti_lookup", json={"base_url": "http://evil.example"})
        c.expect(400 <= r.status_code < 500, f"base_url refused {r.status_code}", f"{r.status_code} {r.text[:200]}")
        r = a("PUT", "/me/plugin-config/cape", json={"allow_private_target": True})
        c.expect(400 <= r.status_code < 500, f"allow_private_target refused {r.status_code}", f"{r.status_code} {r.text[:200]}")
        r = a.post("/jobs", {"observable": "rt.example.com", "analyzers": ["dns"], "tlp": "green",
                             "runtime_configuration": {"dns": {"base_url": "http://evil.example", "resolvers": ["203.0.113.1"]}}})
        c.expect(r.status_code in (201, 400, 422), f"unknown runtime option handled {r.status_code}")
        c.oks.append(f"runtime_configuration kept: {r.json().get('runtime_configuration')}")


def test_f05_1(a):
    with check("F-05-1", "Cache reuse and force_rescan") as c:
        first = make(a, "cache.example.com", analyzers=["dns"], tlp="green")
        second = make(a, "cache.example.com", analyzers=["dns"], tlp="green")
        forced = make(a, "cache.example.com", analyzers=["dns"], tlp="green", force_rescan=True)
        c.expect(not first["reports"][0]["from_cache"], "first run is live")
        c.expect(second["reports"][0]["from_cache"], "second run from the cache")
        c.expect(not forced["reports"][0]["from_cache"], "force_rescan is live")


def test_f06_1(a):
    jobs = load()["jobs"]
    with check("F-06-1", "Job status follows the report statuses") as c:
        for name, want in (("bulk1", "SUCCESS"), ("mixed", "PARTIAL_FAILURE"), ("failed", "FAILED")):
            job = admin().get(f"/jobs/{jobs[name]}").json()
            c.expect(job["status"] == want, f"{name}: {want}",
                     f"{name}: {job['status']} with {[(r['plugin_name'], r['status'], r['errors']) for r in job['reports']]}")


def test_f06_2(a):
    with check("F-06-2", "Only a failed or skipped report can be retried") as c:
        job = make(a, "retry.example.com", analyzers=["dns", "rdap"], tlp="green")
        ids = {r["plugin_name"]: r["id"] for r in job["reports"]}
        r = a.post(f"/jobs/{job['id']}/reports/{ids['dns']}/retry")
        c.expect(400 <= r.status_code < 500, f"successful report refused {r.status_code}", f"{r.status_code} {r.text[:200]}")
        r = a.post(f"/jobs/{job['id']}/reports/{ids['rdap']}/retry")
        c.expect(r.status_code == 200, "failed report re-armed", f"{r.status_code} {r.text[:200]}")
        end = wait_job(a, job["id"])
        c.expect(end["status"] == "PARTIAL_FAILURE", "job ends again", end["status"])


def test_f06_3(a):
    job = load()["jobs"]["bulk1"]
    with check("F-06-3", "A finished job cannot be killed") as c:
        before = a.get(f"/jobs/{job}").json()["status"]
        r = a.post(f"/jobs/{job}/kill")
        c.expect(r.status_code in (400, 409, 422), f"refused {r.status_code}", f"{r.status_code} {r.text[:200]}")
        c.expect(a.get(f"/jobs/{job}").json()["status"] == before, "status unchanged")


def test_f06_4(a):
    with check("F-06-4", "A running job is stopped") as c:
        job = make(a, "kill.example.com", wait=False, analyzers=["rdap", "urlscan", "crtsh", "ipinfo", "shodan_internetdb"], tlp="green")
        r = a.post(f"/jobs/{job['id']}/kill")
        c.expect(r.status_code == 200, "kill accepted", f"{r.status_code} {r.text[:200]}")
        end = wait_job(a, job["id"], 40)
        states = {x["plugin_name"]: x["status"] for x in end["reports"]}
        c.expect(end["status"] in ("KILLED", "PARTIAL_FAILURE"), f"ends {end['status']} {states}", f"{end['status']} {states}")


def test_f07_2(a):
    adm = admin()
    with check("F-07-2", "Jobs record requested_by and origin") as c:
        job = adm.get(f"/jobs/{load()['jobs']['bulk1']}").json()
        c.expect(job["requested_by_name"] == "qa-analyst-a" and job["origin"] == "ui", "session job: qa-analyst-a, ui",
                 f"{job['requested_by_name']} {job['origin']}")
        key = a.post("/auth/api-keys", {"name": "origin", "days_valid": 1}).json()
        job = make(Api(token=key["token"]), "origin.example.com", analyzers=["dns"], tlp="green")
        c.expect(job["origin"] == "api", "token job: api", job["origin"])
        a("DELETE", f"/auth/api-keys/{key['id']}")


def test_f09_1(a):
    with check("F-09-1", "Same Idempotency-Key and body creates one job") as c:
        body = {"observable": "idem.example.com", "analyzers": ["dns"], "tlp": "green"}
        one = a.post("/jobs", body, headers={"Idempotency-Key": "qa-idem-0001-abcdef"})
        two = a.post("/jobs", body, headers={"Idempotency-Key": "qa-idem-0001-abcdef"})
        c.expect(one.json()["id"] == two.json()["id"], "same job returned", f"{one.text[:80]} / {two.text[:80]}")
        c.expect(a.get("/jobs?search=idem.example.com").json()["total"] == 1, "one row")


def test_f09_2(a):
    with check("F-09-2", "A personal token authenticates a script") as c:
        key = a.post("/auth/api-keys", {"name": "script", "days_valid": 1}).json()
        t = Api(token=key["token"])
        c.expect(t.get("/auth/me").json().get("username") == "qa-analyst-a", "identity")
        r = t("POST", "/jobs", json={"observable": "tok.example.com", "analyzers": ["dns"]}, csrf=False)
        c.expect(r.status_code == 201, "job submitted without the CSRF header")
        a("DELETE", f"/auth/api-keys/{key['id']}")


def test_f09_3(a):
    job = load()["jobs"]["bulk1"]
    with check("F-09-3", "JSON and Markdown export", "medium") as c:
        for fmt, kind in (("json", "json"), ("markdown", "markdown"), ("html", "html")):
            r = a.get(f"/jobs/{job}/export?format={fmt}")
            c.expect(r.status_code == 200 and kind in r.headers["content-type"] and "host01.example.com" in r.text.replace("[.]", "."),
                     f"{fmt}: {r.headers.get('content-type')}, {r.headers.get('content-disposition')}", f"{fmt}: {r.status_code} {r.text[:150]}")


def test_f10_1(a):
    with check("F-10-1", "A plugin capped below the job's level is skipped with its reason") as c:
        job = admin().get(f"/jobs/{load()['jobs']['red']}").json()
        c.expect(any(r["plugin_name"] == "dnsbl" and r["status"] == "SKIPPED" and r["errors"] for r in job["reports"]) or job["summary"].get("skipped_plugins"),
                 f"dnsbl not run at RED: {json.dumps(job['summary'])[:200]}", json.dumps(job)[:300])
        c.expect(not any(r["plugin_name"] == "dnsbl" and r["status"] == "SUCCESS" for r in job["reports"]), "dnsbl did not run")
        body = make(a, "clearonly.example.com", analyzers=["crtsh", "dns"], tlp="amber")
        states = {r["plugin_name"]: r["status"] for r in body["reports"]}
        c.expect(states.get("crtsh") in (None, "SKIPPED"), f"GREEN-capped crtsh not run at AMBER: {states}", str(states))


def test_f10_2(a, b):
    jobs = load()["jobs"]
    with check("F-10-2", "AMBER and RED jobs are visible to the submitter's groups only", "critical") as c:
        for name in ("amber_a", "red"):
            c.expect(b.get(f"/jobs/{jobs[name]}").status_code == 404, f"{name}: other group 404")
            c.expect(admin().get(f"/jobs/{jobs[name]}").status_code == 200, f"{name}: administrator 200")
            c.expect(a.get(f"/jobs/{jobs[name]}").status_code == 200, f"{name}: submitter 200")
        c.expect(b.get(f"/jobs/{jobs['url']}").status_code == 200, "GREEN job is shared")
        for path in ("/jobs?search=canary", "/jobs/results?search=canary"):
            c.expect(b.get(path).json()["total"] == 0, f"{path} empty for the other group")


def test_f11_1(a):
    import hashlib
    body = b"MZ" + b"\0" * 58 + b"\x40\0\0\0" + b"PE\0\0" + b"qa synthetic http://dropper.example.com/x " * 20
    with check("F-11-1", "A submitted file is hashed and read locally") as c:
        for name in ("strings_info", "file_info"):  # shipped disabled
            r = admin()("PATCH", f"/admin/plugins/{name}", json={"enabled": True})
            c.expect(r.status_code == 200, f"{name} enabled", r.text[:200])
        r = a.post("/jobs/file", files={"file": ("qa sample é.exe", body)}, data={"options": json.dumps({"analyzers": ["strings_info", "file_info"], "tlp": "red"})})
        if not c.expect(r.status_code == 201, "accepted", f"{r.status_code} {r.text[:300]}"):
            return
        job = wait_job(a, r.json()["id"])
        c.expect((job["sample"] or {}).get("sha256") == hashlib.sha256(body).hexdigest(), "SHA-256 matches")
        c.expect(any(x["status"] == "SUCCESS" for x in job["reports"]), f"{[(x['plugin_name'], x['status'], x['errors']) for x in job['reports']]}",
                 f"{[(x['plugin_name'], x['status'], x['errors']) for x in job['reports']]}")


def test_f12_1():
    adm = admin()
    with check("F-12-1", "Public submission: off, on, bounded view, quota") as c:
        anon = Api(ip="198.18.250.7")
        r = anon.post("/public/submissions", {"value": "pub.example.com"})
        c.expect(r.status_code == 404, "404 while off", f"{r.status_code} {r.text[:150]}")
        r = adm("PATCH", "/admin/settings", json={"values": {"public_submission": True}})
        c.expect(r.status_code == 200, "switched on", r.text[:200])
        try:
            r = anon.post("/public/submissions", {"value": "pub.example.com"})
            c.expect(r.status_code == 201, "201 while on", f"{r.status_code} {r.text[:200]}")
            c.expect(not {"requested_by_name", "submitter_ip", "reports"} & set(r.json()), "no internal field in the answer")
            codes = [anon.post("/public/submissions", {"value": f"pub{i}.example.com"}).status_code for i in range(11)]
            c.expect(codes[-1] == 429 and codes.count(201) <= 10, f"quota: {codes}", f"no quota: {codes}")
            c.expect(anon.get(f"/public/submissions/{load()['jobs']['amber_a']}").status_code == 404, "an internal job is not readable through the public view")
        finally:
            adm("PATCH", "/admin/settings", json={"values": {"public_submission": False}})


def test_f13_1(a):
    with check("F-13-1", "IOC, blocklist and TAXII feeds; no RED data") as c:
        for path, kind in (("/blocklist/ip", "text/plain"), ("/blocklist/domain", "text/plain"), ("/iocs?min_verdict=suspicious", "json"),
                           ("/iocs/stix?min_verdict=suspicious", "json"), ("/taxii2/", "json")):
            r = a.get(path)
            c.expect(r.status_code == 200 and kind in r.headers["content-type"], f"{path} 200 {r.headers.get('content-type')}",
                     f"{path} {r.status_code} {r.text[:150]}")
            c.expect("9.9.9.77" not in r.text, f"{path} without RED data")
        c.expect("8.8.4.4" in a.get("/blocklist/ip").text and "8.8.4.4" in a.get("/iocs").text, "a malicious GREEN address is listed")
        c.expect("amber-canary" not in user("qa-analyst-b").get("/iocs").text, "another group's AMBER domain is not in the IOC list")
        c.expect("amber-canary" not in user("qa-analyst-b").get("/blocklist/domain").text, "nor in the blocklist")
        c.expect(a.get("/iocs/stix").json().get("type") == "bundle", "STIX bundle")


def test_f15_1(a):
    adm = admin()
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    key = a.post("/auth/api-keys", {"name": "mcp", "days_valid": 1}).json()
    root = adm.post("/auth/api-keys", {
        "name": "mcp-admin", "days_valid": 1,
        "scopes": ["jobs:read", "jobs:write", "settings:manage", "users:manage", "audit:read"],
    }).json()
    head = {"Accept": "application/json, text/event-stream"}
    t, ta = Api(token=key["token"]), Api(token=root["token"])
    with check("F-15-1", "MCP: off by default, follows the caller's rights") as c:
        c.expect(t.post("/mcp/user", call, headers=head).status_code in (403, 404), "user server off by default")
        c.expect(ta.post("/mcp", call, headers=head).status_code in (403, 404), "admin server off by default")
        section = adm.get("/admin/settings").json()["sections"]["mcp"]
        c.oks.append("fields: " + ", ".join(section if isinstance(section, dict) else []))
        r = adm("PUT", "/admin/settings/sections/mcp", json={"values": {"user_enabled": True, "admin_enabled": True, "admin_usernames": ["admin"]}})
        c.expect(r.status_code == 200, "both switched on", r.text[:300])
        try:
            r = t.post("/mcp/user", call, headers=head)
            c.expect(r.status_code == 200 and "submit_scan" in r.text, "user tools listed", f"{r.status_code} {r.text[:200]}")
            c.expect(t.post("/mcp", call, headers=head).status_code in (401, 403, 404), "analyst token refused on the admin server")
            r = ta.post("/mcp", call, headers=head)
            c.expect(r.status_code == 200, "admin server answers a named administrator", f"{r.status_code} {r.text[:200]}")
            tool = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_job", "arguments": {"job_id": load()["jobs"]["bulk0"]}}}
            c.expect(Api().post("/mcp/user", call, headers=head).status_code == 401, "anonymous 401")
            other = user("qa-analyst-b").post("/auth/api-keys", {"name": "mcp-b", "days_valid": 1}).json()
            tool["params"]["arguments"]["job_id"] = load()["jobs"]["amber_a"]
            r = Api(token=other["token"]).post("/mcp/user", tool, headers=head)
            c.expect("amber-canary" not in r.text, "another group's AMBER job is not readable", r.text[:200])
        finally:
            adm("PUT", "/admin/settings/sections/mcp", json={"values": {"user_enabled": False, "admin_enabled": False}})


def test_f16_1(a):
    adm = admin()
    with check("F-16-1", "Investigations are 404 while the switch is off") as c:
        adm("PUT", "/admin/settings/sections/investigations", json={"values": {"enabled": False}})
        try:
            for path in ("/investigations", f"/investigations/{load()['case']}", f"/investigations/{load()['case']}/graph",
                         "/investigation-flows", "/investigation-library/scanners", "/investigation-library/kinds"):
                c.expect(a.get(path).status_code == 404, f"{path} 404", f"{path} {a.get(path).status_code}")
        finally:
            adm("PUT", "/admin/settings/sections/investigations", json={"values": {"enabled": True}})
        c.expect(a.get("/investigations").status_code == 200, "back when on")


def test_f16_2(a):
    adm = admin()
    with check("F-16-2", "Investigation object lifecycles") as c:
        inv = a.post("/investigations", {"title": "Cycle", "tlp": "green"}).json()["id"]
        base = f"/investigations/{inv}"
        n1 = a.post(base + "/nodes", {"value": "n1.example.com"}).json()["id"]
        n2 = a.post(base + "/nodes", {"value": "n2.example.com"}).json()["id"]
        c.expect(a("PATCH", f"{base}/nodes/{n1}", json={"note": "é漢"}).status_code == 200, "node updated")
        e = a.post(base + "/edges", {"source_id": n1, "target_id": n2, "relation": "LINKED"}).json()["id"]
        c.expect(a("PATCH", f"{base}/edges/{e}", json={"relation": "OTHER"}).status_code == 200, "relation renamed")
        g = a.get(base + "/graph").json()
        c.expect(len(g["nodes"]) == 2 and len(g["edges"]) == 1, "graph 2 nodes 1 relation", str(g)[:200])
        note = a.post(base + "/notes", {"title": "T", "body": "B"}).json()["id"]
        c.expect(a("PUT", f"{base}/notes/{note}", json={"title": "T2", "body": "B"}).status_code == 200, "note updated")
        c.expect(a("DELETE", f"{base}/notes/{note}").status_code == 204 and a.get(base + "/notes").json() == [], "note deleted")
        task = a.post(base + "/tasks", {"title": "Do"}).json()["id"]
        c.expect(a("PATCH", f"{base}/tasks/{task}", json={"done": True}).status_code == 200, "task done")
        c.expect(a("DELETE", f"{base}/tasks/{task}").status_code == 204, "task deleted")
        scans = a.get(f"{base}/nodes/{n1}/scanners").json()
        c.expect(len(scans) > 3, f"{len(scans)} scanners for a domain")
        r = a.post(f"{base}/nodes/{n1}/scans", {"scanner": "dns"})
        c.expect(r.status_code == 202, "scan accepted", r.text[:200])
        kinds = adm.post("/investigation-library/kinds", {"name": "qa_kind", "label": "QA", "icon": "box", "colour": "#336699"})
        c.expect(kinds.status_code == 201, "kind created", kinds.text[:200])
        if kinds.status_code == 201:
            c.expect(adm("DELETE", f"/investigation-library/kinds/{kinds.json()['id']}").status_code == 204, "kind deleted")
        f = a.post("/investigation-flows", {"name": "QA flow", "input_kind": "domain", "steps": [{"id": "s1", "scanner": "dns"}]})
        c.expect(f.status_code == 201, "flow created", f.text[:200])
        if f.status_code == 201:
            fid = f.json()["id"]
            r = a.post(base + "/flow-runs", {"flow_id": fid, "node_ids": [n2]})
            c.expect(r.status_code == 202, "flow started", r.text[:200])
            time.sleep(4)
            c.expect(a("DELETE", f"/investigation-flows/{fid}").status_code == 204, "flow deleted")
        c.expect(a("DELETE", f"{base}/nodes/{n2}").status_code == 204, "node deleted")
        c.expect(len(a.get(base + "/graph").json()["edges"]) == 0 or n2 not in str(a.get(base + "/graph").json()["edges"]), "its relations are gone")
        c.expect(a("DELETE", base).status_code == 204 and a.get(base).status_code == 404, "case deleted then 404")


def test_f16_3(a, b):
    case = load()["case"]
    with check("F-16-3", "A case is visible to its owner and members only", "critical") as c:
        c.expect(b.get(f"/investigations/{case}").status_code == 404, "other user 404")
        c.expect(case not in b.get("/investigations").text, "not listed")
        c.expect("case.example.com" not in b.get("/investigations/search?q=case.example").text, "not in the search")
        r = a.post(f"/investigations/{case}/members", {"username": "qa-analyst-b"})
        c.expect(r.status_code == 200 and b.get(f"/investigations/{case}").status_code == 200, "member can open it", r.text[:200])
        bid = load()["users"]["qa-analyst-b"]["id"]
        a("DELETE", f"/investigations/{case}/members/{bid}")
        c.expect(b.get(f"/investigations/{case}").status_code == 404, "404 again once removed")
        inv = a.post("/investigations", {"title": "green case", "tlp": "green"}).json()["id"]
        code = b.get(f"/investigations/{inv}").status_code
        c.oks.append(f"a GREEN case answers {code} to another user (shared like GREEN jobs)" if code == 200 else f"GREEN case {code}")
        a("DELETE", f"/investigations/{inv}")


def test_f17_1():
    adm = admin()
    with check("F-17-1", "Sensitive actions are audited and the chain verifies") as c:
        first = adm.get("/admin/audit?page_size=100").json()
        actions = {i["action"] for i in first["items"]}
        for page in range(2, first["total"] // 100 + 2):
            actions |= {i["action"] for i in adm.get(f"/admin/audit?page_size=100&page={page}").json()["items"]}
        c.oks.append("actions: " + ", ".join(sorted(actions)))
        for word in ("login", "mfa", "password", "user", "group", "settings", "api_key", "playbook", "plugin"):
            c.expect(any(word in x for x in actions), f"{word} audited")
        r = adm.get("/admin/audit/verify")
        c.expect(r.status_code == 200, f"chain: {r.text[:150]}")


def test_f17_2():
    adm = sensitive()
    with check("F-17-2", "Configuration export holds no credential", "critical") as c:
        canary = "qa-canary-smtp-Zx81Kq"
        r = adm("PUT", "/admin/settings/sections/smtp", json={"values": {"host": "smtp.example.com", "username": "u", "password": canary, "sender": "qa@example.com"}})
        c.expect(r.status_code == 200, "SMTP credential saved", r.text[:200])
        c.expect(canary not in adm.get("/admin/settings").text, "GET settings without the credential")
        r = adm.get("/admin/settings/export")
        c.expect(r.status_code == 200 and canary not in r.text, "export without the credential")
        r = adm("PUT", "/admin/plugins/shodan/secrets/api_key", json={"value": "qa-canary-shodan-Pq72"})
        c.expect(r.status_code == 200, "plugin key saved", r.text[:200])
        c.expect("qa-canary-shodan-Pq72" not in adm.get("/admin/plugins").text, "plugin list shows a hint only")
