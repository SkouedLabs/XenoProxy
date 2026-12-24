"""First sign-in, accounts and seeds. Runs first: the other files use its state."""

import pyotp
from qa import (ADMIN_PASSWORD, USER_PASSWORD, Api, Check, admin, cookie_of, fresh_code, load,
                login, save, user)

NEW_ADMIN = "Qualif-" + ADMIN_PASSWORD[4:]


def test_auth_10_bootstrap_admin():
    with Check("AUTH-10", "Bootstrap administrator", "auth", "high",
               expected="Password change and MFA enrolment are forced before anything else") as c:
        api, r = login("admin", ADMIN_PASSWORD)
        c.expect(r.status_code == 200, f"bootstrap sign-in {r.status_code}")
        me = r.json()["user"]
        c.expect(me["must_change_password"], "must_change_password is set at first sign-in")
        r = api.get("/admin/users")
        c.expect(r.status_code == 403 and "PASSWORD_CHANGE" in r.text, f"admin route before change: {r.status_code} {r.text[:120]}")
        r = api.post("/auth/password", {"current_password": ADMIN_PASSWORD, "new_password": NEW_ADMIN})
        c.expect(r.status_code == 200, f"password changed {r.status_code} {r.text[:100]}")
        api, r = login("admin", NEW_ADMIN)
        old = Api().post("/auth/login", {"username": "admin", "password": ADMIN_PASSWORD})
        c.expect(old.status_code == 401, f"old password refused {old.status_code}")
        save(admin_cookie=api.cookie, admin_password=NEW_ADMIN)


def test_auth_09_admin_mfa():
    with Check("AUTH-09", "MFA enforced for administrators", "auth", "high",
               expected="403 on /admin until enrolment, then reachable") as c:
        api = admin()
        r = api.get("/admin/users")
        c.expect(r.status_code == 403 and "MFA_ENROLMENT" in r.text, f"without a second factor: {r.status_code} {r.text[:120]}")
        e = api.post("/auth/mfa/enrol").json()
        r = api.post("/auth/mfa/confirm", {"code": fresh_code(e["secret"])})
        c.expect(r.status_code == 200 and len(r.json()["codes"]) >= 8, f"enrolment confirmed {r.status_code}")
        save(admin_totp=e["secret"], admin_codes=r.json()["codes"])
        r = api.get("/admin/users")
        c.expect(r.status_code == 200, f"after enrolment: {r.status_code}")
        save(admin_cookie=cookie_of(r) or api.cookie)


def test_users_created():
    api = admin()
    groups = {}
    for name in ("qa-team-a", "qa-team-b"):
        r = api.post("/admin/groups", {"name": name, "description": "synthetic", "external_names": []})
        assert r.status_code == 201, r.text
        groups[name] = r.json()["id"]
    users = {}
    for name, group in (("qa-analyst-a", "qa-team-a"), ("qa-analyst-b", "qa-team-b"), ("qa-lock", "qa-team-b"),
                        ("qa-change", "qa-team-b"), ("qa-local-clash", "qa-team-b")):
        r = api.post("/admin/users", {"username": name, "email": f"{name}@example.com", "group_ids": [groups[group]]})
        assert r.status_code == 201, r.text
        initial = r.json()["initial_password"]
        client, first = login(name, initial)
        assert first.status_code == 200, first.text
        r2 = client.post("/auth/password", {"current_password": initial, "new_password": USER_PASSWORD})
        assert r2.status_code == 200, r2.text
        client, second = login(name, USER_PASSWORD)
        users[name] = {"id": r.json()["id"], "cookie": client.cookie}
    save(users=users, groups=groups)
    for name in users:
        assert user(name).get("/auth/me").json()["username"] == name
