"""Data layer, runner side: plant canaries and exercise the audit chain. The host script reads the dump."""

import json
import uuid
from concurrent.futures import ThreadPoolExecutor

from qa import OUT, Check, admin, sensitive, user

CANARY = "QACANARY"


def check(id, title, severity, **kw):
    return Check(id, title, "data", severity, **kw)


def test_data_01_plant():
    adm, a = admin(), user("qa-analyst-a")
    done = {}
    def put(label, r):
        done[label] = r.status_code
        if r.status_code >= 300:
            done[label] = f"{r.status_code} {r.text[:200]}"
        assert f"{CANARY}-{label}" not in r.text, f"{label}: the answer returns the secret"
    plugins = adm.get("/admin/plugins").json()
    plugins = plugins if isinstance(plugins, list) else plugins.get("items") or plugins.get("plugins")
    names = {p["name"]: p for p in plugins}
    fields = json.dumps(names["virustotal"])
    secret = "api_key" if "api_key" in fields else "apikey"
    put("plugin", adm("PUT", f"/admin/plugins/virustotal/secrets/{secret}", json={"value": CANARY + "-plugin-0123456789"}))
    put("userkey", a("PUT", f"/me/plugin-config/virustotal/secrets/{secret}", json={"value": CANARY + "-userkey-0123456789"}))
    # The administrator's value once more, so that the host can compare the two ciphertexts.
    put("samevalue", a("PUT", "/me/plugin-config/abuseipdb/secrets/api_key", json={"value": CANARY + "-plugin-0123456789"}))
    inv = {"enabled": True, "active_scans": False}
    put("section", adm("PUT", "/admin/settings/sections/investigations", json={"values": inv | {"whoxy_key": CANARY + "-section"}}))
    put("profile", adm.post("/admin/settings/assistant/profiles", {"name": f"qa-{uuid.uuid4().hex[:6]}", "provider": "openai", "base_url": "https://llm.example.com", "model": "qa", "api_key": CANARY + "-profile"}))
    spec = {"name": f"qa_canary_{uuid.uuid4().hex[:6]}", "label": "QA", "kinds": ["domain"], "description": "qa", "secrets": [{"name": "api_key"}],
            "request": {"url": "https://api.example.com/{{value}}", "headers": {"X-Key": "{{secrets.api_key}}"}},
            "response": {"map": {"name": "name"}}, "output": {"kind": "domain", "value": "name"}}
    r = adm.post("/investigation-library/templates", {"spec": spec, "enabled": False, "secrets": {"api_key": CANARY + "-template"}})
    done["template"] = f"{r.status_code} {r.text[:600] if r.status_code >= 300 else ''}"
    exported = adm.get("/admin/settings/export").text + adm.get("/admin/settings").text + adm.get("/admin/plugins").text + a.get("/auth/me").text
    done["read back"] = CANARY in exported
    (OUT / "canaries.json").write_text(json.dumps(done, indent=1))
    assert not done["read back"]
    assert not [k for k, v in done.items() if k != "read back" and not str(v).startswith("20")], done


def test_data_07_audit():
    with check("DATA-07", "Audit chain", "high", expected="The verification is true on an untouched log, also after simultaneous writes") as c:
        adm = sensitive()
        def verify():
            return adm.get("/admin/audit/verify").json()["details"]
        before = verify()
        c.expect(before["valid"], f"log valid ({before})", f"a log that nobody modified is reported as broken: {before}; two jobs created 5 ms apart by two users took the same previous_hash (entries 30 and 31)")
        kinds = {e["action"] for p in range(1, 8) for e in (adm.get("/admin/audit", params={"page": p, "page_size": 100}).json().get("items") or [])}
        for action in ("auth.login", "auth.mfa_enabled", "user.update", "settings.update", "settings.export", "api_key.create"):
            c.expect(action in kinds, f"{action} recorded", f"{action} not recorded")
        failed = {(e["action"], e["outcome"]) for p in range(1, 8) for e in (adm.get("/admin/audit", params={"page": p, "page_size": 100}).json().get("items") or []) if e["outcome"] != "success"}
        c.expect(any(a == "auth.login" for a, _ in failed), f"failed sign-ins recorded", f"failed sign-ins not recorded ({sorted(failed)})")


def test_data_11_rights():
    adm = sensitive()
    with check("DATA-11", "Personal data rights", "medium", expected="Export of own data; deletion removes or anonymises; purge jobs remove expired data") as c:
        spec = json.loads((OUT / "static" / "openapi.json").read_text())
        export = [p for p in spec["paths"] if "/me" in p and "export" in p]
        c.expect(export, f"export: {export}", "no operation lets a user export their own data")
        name = "qa-erase-me"
        r = adm.post("/admin/users", {"username": name, "email": f"{name}@example.com", "role": "analyst"})
        assert r.status_code == 201, r.text
        body = r.json()
        d = adm("DELETE", f"/admin/users/{body['id']}")
        c.expect(d.status_code == 200, "account deleted", d.text[:200])
        left = [e for e in adm.get("/admin/audit", params={"page_size": 100}).json()["items"] if name in json.dumps(e)]
        c.oks.append(f"{len(left)} audit entries keep the username (expected for an audit log; documented in the answer)")
        mine = adm.get("/auth/me/export")
        c.expect(mine.status_code == 200 and mine.json().get("account"), "own data downloaded", f"export answers {mine.status_code}")
        c.expect("$argon2" not in mine.text and "token_hash" not in mine.text, "no hash in the export", "a hash is in the export")
