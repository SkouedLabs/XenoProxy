"""Authorization: every operation against every role, objects of others, mass assignment."""

import json
import re
import uuid
from concurrent.futures import ThreadPoolExecutor

from qa import OUT, USER_PASSWORD, Api, Check, admin, load, login, sensitive, user

ROUTES = json.loads((OUT / "static/routes.json").read_text("utf-8"))
PUBLIC = {"/api/health", "/api/v1/auth/methods", "/api/v1/auth/login", "/api/v1/auth/login/mfa", "/api/v1/auth/logout",
          "/api/v1/auth/oidc/start", "/api/v1/auth/oidc/callback"}
ANALYST = {"jobs:read", "jobs:write", "jobs:tag", "jobs:export", "analyzers:read", "playbooks:read", "keys:manage"}


def check(id, title, severity="critical", **kw):
    return Check(id, title, "authz", severity, **kw)


def rand(path):
    return re.sub(r"\{(\w+)\}", lambda m: "ip" if m[1] == "kind" else str(uuid.uuid4()), path)


def sweep(api, rows):
    def one(row):
        m, p, perm = row
        r = api(m, rand(p), json={} if m in ("POST", "PUT", "PATCH") else None) if m != "GET" else api(m, rand(p))
        return m, p, perm, r.status_code, r.text[:80]
    with ThreadPoolExecutor(8) as pool:
        return list(pool.map(one, rows))


def test_az_01():
    with check("AZ-01", "Deny by default: every route without a session") as c:
        rows = [r for r in ROUTES if r[1] not in PUBLIC and "/public/" not in r[1]]
        got = sweep(Api(), rows)
        wrong = [f"{m} {p} {code}" for m, p, _, code, _ in got if code != 401]
        c.expect(not wrong, f"{len(got)} routes answer 401", f"not 401: {wrong}")
        got = sweep(Api(cookie="x" * 43), rows)
        wrong = [f"{m} {p} {code}" for m, p, _, code, _ in got if code != 401]
        c.expect(not wrong, "same with an invented cookie", f"invented cookie: {wrong}")
        got = sweep(Api(token="xenoproxy_" + "a" * 43), rows)
        wrong = [f"{m} {p} {code}" for m, p, _, code, _ in got if code != 401]
        c.expect(not wrong, "same with an invented token", f"invented token: {wrong}")


def test_az_02_05():
    a = user("qa-analyst-a")
    skip = {"/api/v1/auth/logout", "/api/v1/auth/legal/refuse"}
    got = sweep(a, [r for r in ROUTES if r[1] not in skip and r[1] not in PUBLIC and "/public/" not in r[1] and not r[1].startswith("/api/v1/auth/")])
    with check("AZ-02", "Operation × role matrix", "high", expected="docs/users-and-rights.md: two roles") as c:
        (OUT / "authz-analyst.json").write_text(json.dumps([[m, p, perm, code] for m, p, perm, code, _ in got], indent=0))
        c.artifacts.append({"path": "artifacts/authz-analyst.json", "label": "Analyst answers per operation"})
        denied = [x for x in got if x[2] != "None" and x[2] not in ANALYST]
        allowed = [x for x in got if x[2] in ANALYST]
        wrong = [f"{m} {p} ({perm}) {code}" for m, p, perm, code, _ in denied if code != 403]
        c.expect(not wrong, f"{len(denied)} operations outside the role: 403", f"analyst not refused: {wrong}")
        wrong = [f"{m} {p} ({perm}) {code} {t}" for m, p, perm, code, t in allowed if code in (401, 403)]
        c.expect(not wrong, f"{len(allowed)} operations of the role: not refused", f"analyst wrongly refused: {wrong}")
        wrong = [f"{m} {p} {code}" for m, p, _, code, _ in sweep(admin(), [r for r in ROUTES if r[0] == "GET" and r[2] != "None" and not r[1].endswith("events")]) if code in (401, 403)]
        c.expect(not wrong, "the administrator is refused nowhere", f"administrator refused: {wrong}")
    with check("AZ-05", "Administration routes for a non-administrator") as c:
        adm_routes = [x for x in got if "/admin/" in x[1]]
        wrong = [f"{m} {p} {code}" for m, p, _, code, _ in adm_routes if code not in (403, 404)]
        c.expect(not wrong, f"{len(adm_routes)} administration operations refused", f"answered: {wrong}")
        for m, p, body in (("POST", "/admin/users", {"username": "evil", "role": "admin"}), ("PATCH", f"/admin/users/{load()['users']['qa-analyst-a']['id']}", {"role": "admin"}),
                           ("PATCH", "/admin/settings", {"values": {"require_mfa_for_admins": False}}), ("GET", "/admin/settings/export", None)):
            r = a(m, p, json=body) if body else a(m, p)
            c.expect(r.status_code == 403, f"{m} {p.split('/')[2]} with a valid body: 403", f"{m} {p}: {r.status_code}")


def test_az_03():
    s = load()
    a, b = user("qa-analyst-a"), user("qa-analyst-b")
    job, case, node, note = s["jobs"]["amber_a"], s["case"], s["nodes"][0], s["note"]
    # B may have been a member during the functional tests.
    a("DELETE", f"/investigations/{case}/members/{s['users']['qa-analyst-b']['id']}")
    with check("AZ-03", "Objects of another user") as c:
        report = a.get(f"/jobs/{job}").json()["reports"][0]
        reads = [f"/jobs/{job}{x}" for x in ("", "/children", "/recap", "/graph/export", "/detection-graph", "/reports", "/reports/dns", "/reports/dns/raw", "/events", "/export", "/artifacts", "/iocs", "/takedown-draft", f"/reports/{report['id']}/screenshot")]
        reads += [f"/investigations/{case}{x}" for x in ("", "/graph", "/notes", "/members", "/overview", f"/nodes/{node}/scanners", f"/path?source={node}&target={s['nodes'][1]}")]
        for p in reads:
            r = b.get(p)
            c.expect(r.status_code == 404, "404", f"GET {p}: {r.status_code}")
        writes = [("POST", f"/jobs/{job}/kill", None), ("POST", f"/jobs/{job}/rerun", None), ("PATCH", f"/jobs/{job}/tags", {"tags": ["pwn"]}), ("POST", f"/jobs/{job}/reports/{report['id']}/retry", None),
                  ("PATCH", f"/investigations/{case}", {"title": "pwn"}), ("DELETE", f"/investigations/{case}", None), ("POST", f"/investigations/{case}/nodes", {"value": "evil.example.com"}),
                  ("PATCH", f"/investigations/{case}/nodes/{node}", {"note": "pwn"}), ("DELETE", f"/investigations/{case}/nodes/{node}", None), ("PUT", f"/investigations/{case}/notes/{note}", {"title": "pwn"}),
                  ("DELETE", f"/investigations/{case}/notes/{note}", None), ("POST", f"/investigations/{case}/members", {"username": "qa-analyst-b"}), ("POST", f"/investigations/{case}/nodes/{node}/scans", {"scanner": "dns"}),
                  ("POST", f"/investigations/{case}/import", {"entities": [{"ref": "1", "value": "x.example.com"}]}), ("POST", f"/investigations/{case}/tasks", {"title": "pwn"})]
        for m, p, body in writes:
            r = b(m, p, json=body) if body else b(m, p)
            c.expect(r.status_code == 404, "404", f"{m} {p}: {r.status_code} {r.text[:100]}")
        # An object of A addressed through a case of B.
        mine = b.post("/investigations", {"title": "case of B"}).json()["id"]
        for m, p, body in (("PATCH", f"/investigations/{mine}/nodes/{node}", {"note": "pwn"}), ("DELETE", f"/investigations/{mine}/nodes/{node}", None), ("PUT", f"/investigations/{mine}/notes/{note}", {"title": "pwn"}), ("GET", f"/investigations/{mine}/nodes/{node}/scanners", None)):
            r = b(m, p, json=body) if body else b(m, p)
            c.expect(r.status_code == 404, "404", f"{m} A's object through B's case: {r.status_code}")
        b("DELETE", f"/investigations/{mine}")
        for p in ("/jobs?search=amber-canary", "/jobs/results?search=amber-canary", "/iocs", "/iocs/stix", "/taxii2/roots/default/collections/", "/investigations", "/investigations/search?q=case.example", "/captures"):
            c.expect("amber-canary" not in b.get(p).text and case not in b.get(p).text, f"{p} without A's objects")
        r = b.post("/reports/search", {"contains": "amber-canary", "limit": 50})
        c.expect(r.status_code == 200 and "amber-canary" not in r.text, "payload search without A's objects", f"{r.status_code} {r.text[:150]}")
        key = a.post("/auth/api-keys", {"name": "qa-obj"}).json()
        c.expect(b("DELETE", f"/auth/api-keys/{key['id']}").status_code == 404, "A's API key cannot be revoked by B")
        a("DELETE", f"/auth/api-keys/{key['id']}")
        got = a.get(f"/investigations/{case}/graph").text
        c.expect("pwn" not in got and "evil" not in got and "pwn" not in a.get(f"/jobs/{job}").text, "nothing changed")


def test_az_04():
    s = load()
    a, adm = user("qa-analyst-a"), admin()
    me = s["users"]["qa-analyst-a"]["id"]
    bid = s["users"]["qa-analyst-b"]["id"]
    with check("AZ-04", "Mass assignment") as c:
        for m, p, body in (("PUT", "/auth/me/preferences", {"role": "admin"}), ("PUT", "/auth/me/preferences", {"default_playbook": None, "is_admin": True}),
                           ("POST", "/jobs", {"observable": "mass.example.com", "requested_by_id": bid}), ("POST", "/jobs", {"observable": "mass.example.com", "verdict": "malicious"}),
                           ("POST", "/auth/api-keys", {"name": "x", "scopes": ["admin"]}), ("POST", "/auth/api-keys", {"name": "x", "user_id": bid})):
            r = a(m, p, json=body)
            c.expect(r.status_code == 422, f"{p} {list(body)[-1]}: 422", f"{m} {p} {list(body)[-1]}: {r.status_code}")
        r = a.post("/investigations", {"title": "mass", "owner_id": bid, "created_by_id": bid, "role": "admin"})
        if r.status_code == 201:
            listed = r.json()["id"] in user("qa-analyst-b").get("/investigations").text
            c.expect(not listed, "owner_id on a case is ignored, the case stays A's (unknown field not refused: see API-04)", "the case now belongs to B")
            a("DELETE", f"/investigations/{r.json()['id']}")
        c.expect(a.get("/auth/me").json()["role"] == "analyst", "still analyst")
        r = adm("PATCH", f"/admin/users/{me}", json={"password_hash": "x"})
        c.expect(r.status_code == 422, "administrator cannot write internal columns: 422", str(r.status_code))


def test_az_07():
    adm = sensitive()
    with check("AZ-07", "Privilege changes apply at once", "high") as c:
        r = adm.post("/admin/users", {"username": "qa-priv", "role": "admin", "password": USER_PASSWORD})
        if r.status_code == 409:
            uid = next(u["id"] for u in adm.get("/admin/users").json() if u["username"] == "qa-priv")
        else:
            uid = r.json()["id"]
        api, first = login("qa-priv", USER_PASSWORD)
        c.expect(first.status_code == 200, "sign-in", first.text[:150])
        r = api.get("/admin/users")
        c.expect(r.status_code == 403, "administrator without second factor: 403", str(r.status_code))
        adm("PATCH", f"/admin/users/{uid}", json={"role": "analyst"})
        r = api.get("/auth/me")
        c.expect(r.status_code == 401 or r.json()["role"] == "analyst", "demoted on the next request")
        c.expect(r.status_code == 401, "the session is revoked or rotated on a role change", "docs/security.md says session identifiers rotate at any privilege change: the same cookie still works after the role change")
        api2, _ = login("qa-priv", USER_PASSWORD)
        adm("PATCH", f"/admin/users/{uid}", json={"is_active": False})
        c.expect(api2.get("/auth/me").status_code == 401, "a disabled account loses its session at once")
        c.expect(login("qa-priv", USER_PASSWORD)[1].status_code == 401, "and cannot sign in")
        adm("DELETE", f"/admin/users/{uid}")
        me = adm.get("/auth/me").json()["id"]
        r = adm("PATCH", f"/admin/users/{me}", json={"role": "analyst"})
        c.expect(r.status_code in (400, 403, 409, 422), f"the last administrator cannot demote itself ({r.status_code})", f"self-demotion: {r.status_code}")
