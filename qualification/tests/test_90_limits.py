"""Rate limits (dedicated addresses and accounts, run last) and assistant off state."""

import json

from qa import EDGE, OUT, USER_PASSWORD, Api, Check, admin, login


def burst(api, n, method, path, **kw):
    codes = [api(method, path, **kw).status_code for _ in range(n)]
    return codes.index(429) + 1 if 429 in codes else None, codes


def test_vuln_11():
    adm = admin()
    r = adm.post("/admin/users", {"username": "qa-limits", "password": USER_PASSWORD, "role": "analyst"})
    who, _ = login("qa-limits", USER_PASSWORD)
    with Check("VULN-11", "Rate limits", "vuln", "medium", expected="Sign-in, reset, MFA, API keys, exports and uploads answer 429 past the limit") as c:
        assert who.cookie, r.text
        at, codes = burst(Api(ip="198.19.1.1"), 12, "POST", "/auth/login", json={"username": "nobody-qa", "password": "x-wrong-x"})
        c.expect(at, f"sign-in: 429 at attempt {at}", f"sign-in: {set(codes)}")
        at, codes = burst(Api(ip="198.19.1.2"), 12, "POST", "/auth/login/mfa", json={"challenge_token": "x" * 40, "code": "000000"})
        c.expect(at, f"second factor: 429 at attempt {at}", f"second factor: {set(codes)}")
        at, codes = burst(Api(who.cookie, ip="198.19.1.3"), 7, "POST", "/auth/password", json={"current_password": "wrong-wrong", "new_password": "Zz-unused-value-91!"})
        c.expect(at, f"password change: 429 at attempt {at}", f"password change: {set(codes)}")
        at, codes = burst(Api(who.cookie, ip="198.19.1.4"), 23, "POST", "/auth/api-keys", json={"name": "limit", "days_valid": 1})
        c.expect(at, f"API keys: 429 at attempt {at}", f"API keys: {set(codes)}")
        at, codes = burst(Api(who.cookie, ip="198.19.1.5"), 63, "POST", "/jobs", json={})
        c.expect(at, f"scan submission and file upload: 429 at attempt {at}", f"scan submission: {set(codes)}")
        for what, path in (("settings export", "/admin/settings/export"), ("IOC export", "/iocs/stix")):
            at, codes = burst(Api(adm.cookie, base=EDGE), 60, "GET", path)
            c.expect(at, f"{what}: 429 at request {at} at the entry point (the general /api/ limit; no own limit)", f"{what}: {set(codes)}")
        c.oks.append("no self-service password reset exists; counters live in the memory of one process, per address")


def test_llm_off():
    adm = admin()
    routes = [x for x in json.loads((OUT / "static/routes.json").read_text()) if "/assistant" in x[1]]
    with Check("LLM-05/off", "Assistant and model server checks while switched off", "llm", "medium", expected="Off by default; no route calls a model server") as c:
        values = adm.get("/admin/settings").json()["sections"]["assistant"]
        c.expect(values["enabled"] is False and values["agent_enabled"] is False and values["allow_writes"] is False, "assistant, agent mode and write actions are off")
        state = adm.get("/assistant?surface=user").json()
        c.expect(state["available"] is False, f"status: {state['reason']}")
        for surface in ("user", "admin"):
            r = adm.post(f"/assistant/conversations?surface={surface}", {})
            c.expect(r.status_code in (403, 404, 409, 422, 503), f"new conversation ({surface}): {r.status_code} {r.json()['error']['message'][:80] if r.status_code >= 400 else ''}", f"new conversation ({surface}) accepted while off: {r.status_code}")
        seen = {}
        for method, path, *_ in routes:
            r = adm(method, path.replace("/api/v1", "").replace("{", "").replace("}", ""), **({"json": {"message": "hi", "content": "hi"}} if method in ("POST", "PUT", "PATCH") else {}))
            seen[f"{method} {path}"] = r.status_code
        c.expect(all(v < 500 for v in seen.values()), "no 5xx", f"5xx: {[k for k, v in seen.items() if v >= 500]}")
        c.oks.append(str(seen)[:1200])
