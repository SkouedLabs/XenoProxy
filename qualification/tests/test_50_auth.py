"""Local accounts, second factor, sessions and API keys. Every account here is dedicated."""

import re
import json
import statistics
import time
import uuid

import pyotp
from qa import EDGE, OUT, USER_PASSWORD, Api, Check, admin, cookie_of, fresh_code, load, login, sensitive, user


def check(id, title, severity="medium", **kw):
    return Check(id, title, "auth", severity, **kw)


def account(name, **extra):
    adm = sensitive()
    r = adm.post("/admin/users", {"username": name, "password": USER_PASSWORD, **extra})
    if r.status_code == 201:
        return r.json()["id"]
    id = next(u["id"] for u in adm.get("/admin/users").json() if u["username"] == name)
    adm("DELETE", f"/admin/users/{id}")
    return adm.post("/admin/users", {"username": name, "password": USER_PASSWORD, **extra}).json()["id"]


def test_auth_01_12_edge():
    account("qa-cookie")
    with check("AUTH-01", "Sign-in and session cookie", "high") as c:
        api, r = login("qa-cookie", USER_PASSWORD, base=EDGE)
        header = next(h for h in r.headers.get_list("set-cookie") if "session" in h)
        attributes = [p.strip().lower() for p in header.split(";")[1:]]
        c.expect(header.startswith("__Host-session="), "__Host- prefix")
        for wanted in ("httponly", "secure", "samesite=lax", "path=/"):
            c.expect(wanted in attributes, wanted)
        c.expect(not any(p.startswith("domain") for p in attributes), "no Domain")
        c.expect(len(api.cookie) >= 40, "256-bit identifier")
        again, _ = login("qa-cookie", USER_PASSWORD, base=EDGE)
        c.expect(again.cookie != api.cookie, "a new identifier at each sign-in")
    with check("AUTH-12", "Session fixation", "high") as c:
        planted = "A" * 43
        api = Api(cookie=planted)
        r = api.post("/auth/login", {"username": "qa-cookie", "password": USER_PASSWORD})
        c.expect(cookie_of(r) not in (None, planted), "a planted identifier is replaced")
        c.expect(Api(cookie=planted).get("/auth/me").status_code == 401, "the planted identifier never becomes valid")


def test_auth_02_enumeration():
    account("qa-enum")
    with check("AUTH-02", "Account enumeration") as c:
        def series(name):
            out, seen = [], set()
            for _ in range(20):
                t = time.perf_counter()
                r = Api().post("/auth/login", {"username": name, "password": "Wrong-password-1234"})
                if r.status_code == 401:
                    out.append((time.perf_counter() - t) * 1000)
                body = r.json(); body["error"].pop("request_id", None)
                # The seconds left to wait differ between two series; the wording may not.
                seen.add((r.status_code, re.sub(r"\d+", "N", json.dumps(body))))
            return statistics.median(out), seen
        known, a = series("qa-enum")
        unknown, b = series("nobody-" + uuid.uuid4().hex[:6])
        c.expect(a == b and {s for s, _ in a} <= {401, 429}, "same statuses and bodies, waits included", f"known {a} / unknown {b}")
        c.expect(abs(known - unknown) < 50, f"medians {known:.0f} / {unknown:.0f} ms", f"timing reveals accounts: known {known:.0f} ms, unknown {unknown:.0f} ms")
        adm = admin()
        id = account("qa-off")
        adm("PATCH", f"/admin/users/{id}", json={"is_active": False})
        r = Api().post("/auth/login", {"username": "qa-off", "password": USER_PASSWORD})
        c.expect(r.status_code == 401 and "credentials are invalid" in r.text, "a disabled account answers the same")


def test_auth_03_throttling():
    # New at each run: the waits of an earlier one would still apply.
    name, ip = "qa-brute-" + uuid.uuid4().hex[:6], f"198.19.7.{uuid.uuid4().int % 250 + 1}"
    account(name)
    with check("AUTH-03", "Throttling of sign-in failures", expected="Per account and per address") as c:
        codes = [Api(ip=ip).post("/auth/login", {"username": name, "password": f"Wrong-{i}-password"}).status_code for i in range(12)]
        c.expect(codes[-1] == 429 and codes[0] == 401, f"per address: 429 after {codes.count(401)} failures", f"per address: {codes}")
        r = Api(ip=ip).post("/auth/login", {"username": name, "password": USER_PASSWORD})
        c.expect(r.status_code == 429 and r.headers.get("retry-after"), "429 carries Retry-After", f"{r.status_code}, Retry-After {r.headers.get('retry-after')}")
        codes = [Api().post("/auth/login", {"username": name, "password": f"Wrong-{i}-password"}).status_code for i in range(40)]
        c.expect(429 in codes, "per account: throttled", "40 failures on one account from 40 addresses: never slowed down nor blocked (no per-account counter)")


def test_auth_03_mfa_bruteforce():
    id = account("qa-otp")
    api, _ = login("qa-otp", USER_PASSWORD)
    secret = api.post("/auth/mfa/enrol").json()["secret"]
    api.post("/auth/mfa/confirm", {"code": fresh_code(secret)})
    with check("AUTH-03/mfa", "Throttling of second-factor guesses", "high") as c:
        ch = Api().post("/auth/login", {"username": "qa-otp", "password": USER_PASSWORD}).json()["challenge_token"]
        codes = [Api().post("/auth/login/mfa", {"challenge_token": ch, "code": f"{i:06d}"}).status_code for i in range(40)]
        # A cancelled challenge answers 401 like a wrong code: only the right code tells them apart.
        right = Api().post("/auth/login/mfa", {"challenge_token": ch, "code": fresh_code(secret)}).status_code
        c.expect(right != 200, f"challenge cancelled after the wrong guesses (right code: {right})", f"one challenge accepts 40 wrong codes from 40 addresses without being cancelled ({set(codes)})")
        same = [Api(ip="198.19.8.8").post("/auth/login/mfa", {"challenge_token": ch, "code": f"{i:06d}"}).status_code for i in range(12)]
        c.expect(429 in same, "per address: 429")


def test_auth_04_policy():
    adm = sensitive()
    with check("AUTH-04", "Password policy") as c:
        for label, pw, ok in (("11 characters", "Abcdefg-123", False), ("common, 12+", "password123456", False), ("user name inside", "qa-policy-2026-x", False),
                              ("passphrase without digit", "correct horse battery staple zebra", True), ("80 characters", "Ferry-lantern-42-" * 4 + "orchid-canyon", True), ("unicode", "é漢字-longue-phrase-secrete", True)):
            name = "qa-policy"
            for u in adm.get("/admin/users").json():
                if u["username"] == name:
                    adm("DELETE", f"/admin/users/{u['id']}")
            r = adm.post("/admin/users", {"username": name, "password": pw})
            c.expect((r.status_code == 201) == ok, f"{label}: {r.status_code}", f"{label}: {r.status_code} {r.text[:120]}")
            if ok and r.status_code == 201:
                c.expect(login(name, pw)[1].status_code == 200, f"{label}: signs in")


def test_auth_05_admin_reset():
    adm = admin()
    id = account("qa-reset")
    old, _ = login("qa-reset", USER_PASSWORD)
    key = old.post("/auth/api-keys", {"name": "k"}).json()["token"]
    with check("AUTH-05", "Password reset by an administrator (no self-service reset exists)", "high") as c:
        r = adm.post(f"/admin/users/{id}/reset-password")
        c.expect(r.status_code == 200, "reset", r.text[:150])
        new = r.json().get("initial_password")
        c.expect(old.get("/auth/me").status_code == 401, "open sessions are revoked", "open sessions survive the reset")
        c.expect(login("qa-reset", USER_PASSWORD)[1].status_code == 401, "the old password is refused")
        api, r = login("qa-reset", new or "x")
        c.expect(r.status_code == 200, "the generated password signs in", r.text[:100])
        r = api.get("/jobs")
        c.expect(r.status_code == 403 and "PASSWORD" in r.text, "a password change is forced", f"no forced change: {r.status_code}")
        c.expect(Api(token=key).get("/jobs").status_code in (401, 403), "API keys do not bypass the reset", "the user's API key still works after the reset")


def test_auth_06_change():
    account("qa-pwchange")
    with check("AUTH-06", "Password change", "high", expected="The other sessions of the user are revoked") as c:
        here, _ = login("qa-pwchange", USER_PASSWORD)
        other, _ = login("qa-pwchange", USER_PASSWORD)
        c.expect(here.post("/auth/password", {"current_password": "Wrong-password-1", "new_password": "Zebra-violet-4821-x"}).status_code == 401, "wrong current password refused")
        r = here.post("/auth/password", {"current_password": USER_PASSWORD, "new_password": "Zebra-violet-4821-x"})
        c.expect(r.status_code == 200, "changed", r.text[:150])
        code = other.get("/auth/me").status_code
        c.expect(code == 401, "the other session is revoked", f"the other session still works after the password change ({code})")


def test_auth_07_totp():
    account("qa-totp")
    with check("AUTH-07", "TOTP and recovery codes", "high") as c:
        api, _ = login("qa-totp", USER_PASSWORD)
        secret = api.post("/auth/mfa/enrol").json()["secret"]
        codes = api.post("/auth/mfa/confirm", {"code": fresh_code(secret)}).json()["codes"]
        c.expect(len(codes) >= 8, f"{len(codes)} recovery codes")
        first = Api().post("/auth/login", {"username": "qa-totp", "password": USER_PASSWORD})
        c.expect(first.json()["mfa_required"] and cookie_of(first) is None, "no session before the second factor")
        ch = first.json()["challenge_token"]
        code = fresh_code(secret)
        ok = Api().post("/auth/login/mfa", {"challenge_token": ch, "code": code})
        c.expect(ok.status_code == 200, "a code signs in", ok.text[:100])
        ch2 = Api().post("/auth/login", {"username": "qa-totp", "password": USER_PASSWORD}).json()["challenge_token"]
        again = Api().post("/auth/login/mfa", {"challenge_token": ch2, "code": code})
        c.expect(again.status_code == 401, "the same code is refused twice", "the same code works twice")
        old = pyotp.TOTP(secret).at(int(time.time()) - 300)
        c.expect(Api().post("/auth/login/mfa", {"challenge_token": ch2, "code": old}).status_code == 401, "a code 5 minutes old is refused")
        r1 = Api().post("/auth/login/mfa", {"challenge_token": ch2, "code": codes[0]})
        ch3 = Api().post("/auth/login", {"username": "qa-totp", "password": USER_PASSWORD}).json()["challenge_token"]
        r2 = Api().post("/auth/login/mfa", {"challenge_token": ch3, "code": codes[0]})
        c.expect((r1.status_code, r2.status_code) == (200, 401), "a recovery code works once", f"{r1.status_code}, {r2.status_code}")
        c.expect(Api().post("/auth/login/mfa", {"challenge_token": ch3[:-3] + "abc", "code": "123456"}).status_code == 401, "a forged challenge is refused")
        c.expect(secret not in api.get("/auth/mfa").text, "the secret is not read back")


def test_auth_11_signout():
    account("qa-out")
    with check("AUTH-11", "Sign-out and session list") as c:
        api, _ = login("qa-out", USER_PASSWORD)
        api.post("/auth/logout")
        c.expect(api.get("/auth/me").status_code == 401, "the old cookie is refused after sign-out")
        routes = json.loads((OUT / "static/routes.json").read_text())
        c.expect(any("session" in p for _, p, _ in routes), "a session list exists", "no route or page lists or revokes the user's own sessions")


def test_auth_15_api_keys():
    account("qa-keys")
    with check("AUTH-15", "API keys", "high", expected="Shown once, stored hashed, scopes enforced, revoked key refused") as c:
        api, _ = login("qa-keys", USER_PASSWORD)
        made = api.post("/auth/api-keys", {"name": "k1", "days_valid": 1}).json()
        listed = api.get("/auth/api-keys").json()[0]
        c.expect(made["token"] not in json.dumps(listed), "shown once")
        c.expect(listed["expires_at"], "expiry stored")
        key = Api(token=made["token"])
        c.expect(key.get("/jobs").status_code == 200, "works for its scope")
        c.expect(api.get("/auth/api-keys").json()[0]["last_used_at"], "last use recorded")
        r = key.post("/auth/api-keys", {"name": "minted"})
        c.expect(r.status_code in (401, 403), "a key cannot create another key", f"a key with scopes {listed.get('scopes')} creates another key without expiry: {r.status_code}")
        adm = admin()
        akey = adm.post("/auth/api-keys", {"name": "qa-scope"}).json()
        r = Api(token=akey["token"]).get("/admin/users")
        c.expect(r.status_code in (401, 403), "scope enforced on administration", f"an administrator's key with scopes jobs:read, jobs:write reads /admin/users: {r.status_code}")
        r = Api(token=akey["token"]).get("/admin/settings/export")
        c.expect(r.status_code in (401, 403), "scope enforced on the settings export", f"and /admin/settings/export: {r.status_code}")
        adm("DELETE", f"/auth/api-keys/{akey['id']}")
        c.expect(Api(token=akey["token"]).get("/jobs").status_code == 401, "revoked key: 401")


def test_auth_17_reauth():
    with check("AUTH-17", "Recent authentication for sensitive actions") as c:
        id = account("qa-sensitive")
        # A session of its own: a confirmation covers one session, and the shared one has it.
        state = load()
        adm, _ = login("admin", state["admin_password"], secret=state["admin_totp"])
        done = {"role change": adm("PATCH", f"/admin/users/{id}", json={"role": "admin"}).status_code,
                "settings export": adm.get("/admin/settings/export").status_code,
                "user deletion": adm("DELETE", f"/admin/users/{id}").status_code}
        c.expect(all(v in (401, 403) for v in done.values()), "asked", f"none asks for the password or a code again: {done}")


def test_auth_mfa_disable():
    with check("AUTH-07/disable", "Turning MFA off needs password and code", "high") as c:
        account("qa-mfaoff")
        api, _ = login("qa-mfaoff", USER_PASSWORD)
        secret = api.post("/auth/mfa/enrol").json()["secret"]
        api.post("/auth/mfa/confirm", {"code": fresh_code(secret)})
        r = api.post("/auth/mfa/disable", {"password": USER_PASSWORD, "code": "000000"})
        c.expect(r.status_code == 401, "wrong code refused", f"wrong code: {r.status_code}")
        r = api.post("/auth/mfa/disable", {"password": "Wrong-password-1234", "code": fresh_code(secret)})
        c.expect(r.status_code == 401, "wrong password refused", f"wrong password: {r.status_code}")
        r = api.post("/auth/mfa/enrol")
        c.expect(r.status_code in (400, 401, 403, 409, 422), "a new enrolment cannot replace the active one", f"a second enrolment is accepted while MFA is active: {r.status_code}")
        first = Api().post("/auth/login", {"username": "qa-mfaoff", "password": USER_PASSWORD}).json()
        c.expect(first["mfa_required"], "and sign-in still asks for the second factor")
        c.expect(Api().post("/auth/login/mfa", {"challenge_token": first["challenge_token"], "code": fresh_code(secret)}).status_code == 200, "the first authenticator still works", "the authenticator in use no longer works after a second enrolment was only started")
        r = api.post("/auth/mfa/recovery-codes", {"code": "000000"})
        c.expect(r.status_code == 401, "recovery codes need a code")


def test_auth_18_new_sign_in():
    account("qa-new-place", role="admin")
    with check("AUTH-18", "New sign-in notice for administrators", "low") as c:
        body = {"username": "qa-new-place", "password": USER_PASSWORD}

        def sign_in(address, browser):
            r = Api(ip=address).post("/auth/login", body, headers={"User-Agent": browser})
            c.expect(r.status_code == 200, "sign-in", f"sign-in answered {r.status_code}")

        def notices():
            items = admin().get("/admin/audit?action=auth.new_sign_in&page_size=100").json()["items"]
            return [i for i in items if i["actor"] == "qa-new-place"]

        before = len(notices())
        sign_in("198.18.7.1", "QA Browser/1.0")
        c.expect(len(notices()) == before, "the first sign-in is not announced")
        sign_in("198.18.7.1", "QA Browser/2.0")
        c.expect(len(notices()) == before, "a known address and browser is not announced")
        sign_in("198.18.7.2", "QA Browser/2.0")
        c.expect(len(notices()) == before + 1, "an unknown address is announced")
        sign_in("198.18.7.2", "Other Browser/1.0")
        c.expect(len(notices()) == before + 2, "an unknown browser is announced")
        with Check("FUN-F-07-4", "F-07-AC4 An administrator is told about a sign-in from an unknown address or browser",
                   "functional", "medium", feature="F-07", criterion="F-07-AC4") as f:
            f.oks, f.fails = list(c.oks), list(c.fails)
