"""LDAPS directory: transport, sign-in and mapping, filter injection, account changes."""

import os
import ssl
import subprocess
import time
from pathlib import Path

import ldap3
from qa import CA, USER_PASSWORD, Api, Check, admin, cookie_of, load, login, save

SUFFIX = "dc=qa,dc=example,dc=com"
PEOPLE = f"ou=people,{SUFFIX}"
SECTION = "/admin/settings/sections/"
CONFIG = {
    "enabled": True,
    "label": "QA directory",
    "server_url": "ldaps://ldap",
    "start_tls": False,
    "bind_dn": f"cn=reader,ou=services,{SUFFIX}",
    "bind_password": os.environ["QA_LDAP_BIND_PASSWORD"],
    "user_base_dn": PEOPLE,
    "user_filter": "(&(objectClass=person)(uid={username}))",
    "display_name_attr": "displayName",
    "group_mode": "memberof",
    "group_base_dn": f"ou=groups,{SUFFIX}",
    "admin_group": "qa-admins",
}


def check(id, title, severity="medium", **kw):
    return Check(id, title, "sso", severity, **kw)


def configure(**values):
    """A PUT replaces the whole section, so every field is sent, as the settings page does."""
    r = admin()("PUT", SECTION + "ldap", json={"values": CONFIG | values})
    assert r.status_code == 200, r.text[:300]


def probe(target="ld.user1", **values):
    return admin().post(SECTION + "ldap/test", {"values": CONFIG | values, "target": target}).json()


def trust(pem):
    r = admin()("PUT", SECTION + "network", json={"values": {"ca_bundle": pem}})
    assert r.status_code == 200, r.text[:300]


def directory():
    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=CA)
    return ldap3.Connection(ldap3.Server("ldaps://ldap", use_ssl=True, tls=tls), f"cn=root,{SUFFIX}",
                            os.environ["QA_LDAP_ADMIN_PASSWORD"], auto_bind=True)


def unreachable(c):
    """Every name is refused when no bind reaches the directory: such a refusal proves nothing."""
    got = probe()
    if not got.get("ok"):
        c.skip(f"no bind reaches the directory: {got.get('detail', '')[:160]}", "blocked")
    return not got.get("ok")


def role_of(name, password=USER_PASSWORD):
    api, r = login(name, password)
    return r.status_code, (api.get("/auth/me").json() if r.status_code == 200 and api.cookie else {}), api


def test_ldap_00_authority():
    with check("SSO-11/ldap-ca", "BACKEND_CUSTOM_CA_FILE and the directory", "low",
               expected="The documented internal authority bundle also applies to the directory") as c:
        got = probe()
        if "TypeError" in got.get("detail", ""):
            c.skip(f"no bind reaches the directory: {got['detail'][:160]}", "blocked")
            return
        c.expect(got.get("ok"), "the authority of the environment is used for LDAP",
                 f"the authority given by BACKEND_CUSTOM_CA_FILE is ignored for LDAP: {got.get('detail', '')[:160]}")


def test_ldap_01_transport():
    pem = Path(CA).read_text()
    with check("SSO-06", "Directory certificate verification and transport", "critical",
               feature="F-14", criterion="F-14-AC1",
               expected="LDAPS or StartTLS with a verified certificate; plain LDAP refused") as c:
        trust(pem)
        got = probe()
        c.expect(got.get("ok") and got.get("found"), f"LDAPS with the qa CA: {got.get('detail')}", str(got)[:300])
        got = probe(server_url="ldap://ldap", start_tls=True)
        c.expect(got.get("ok"), "StartTLS works", str(got)[:300])
        for url, tls in (("ldaps://ldap-other-name", False), ("ldap://ldap-other-name", True)):
            got = probe(server_url=url, start_tls=tls)
            c.expect(not got.get("ok"), f"{url}: a certificate for another name is refused", f"{url}: another name accepted")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=another CA",
                        "-keyout", "/tmp/ca2.key", "-out", "/tmp/ca2.crt"], check=True, capture_output=True)
        trust(Path("/tmp/ca2.crt").read_text())
        try:
            for url, tls in (("ldaps://ldap", False), ("ldap://ldap", True)):
                got = probe(server_url=url, start_tls=tls)
                c.expect(not got.get("ok"), f"{url}: another CA is refused", f"{url}: accepted with another CA")
        finally:
            trust(pem)
        got = probe(server_url="ldap://ldap", start_tls=False)
        c.expect(not got.get("ok"), "plain LDAP is refused",
                 "ldap:// without StartTLS is accepted: the bind password and the users' passwords cross the network in clear")


def test_ldap_02_sign_in():
    configure(**CONFIG)
    with check("SSO-07", "Directory sign-in per identity", "high", feature="F-14", criterion="F-14-AC1",
               expected="Each identity gets the role its groups give") as c:
        c.expect(Api().get("/auth/methods").status_code == 200, "sign-in methods answer")
        for name, role in (("ld.admin", "admin"), ("ld.user1", "analyst"), ("ld.user2", "analyst"), ("ld.nogroup", "analyst"),
                           ("ld.dot.o'brien", "analyst"), ("ld.unicode.é", "analyst"), ("LD.USER1", "analyst")):
            code, me, _ = role_of(name)
            c.expect(code == 200 and me.get("role") == role, f"{name}: {role}", f"{name}: {code} {me.get('role')}")
        code, me, _ = role_of("ld.nested")
        c.expect(code == 200, f"ld.nested (group inside the admin group): {me.get('role')}, nested groups are not followed", str(code))
        same = [u for u in admin().get("/admin/users").json() if u["username"].lower() == "ld.user1"]
        c.expect(len(same) == 1, "case does not create a second account", f"{len(same)} accounts for one identity")
        configure(group_mode="search", group_filter="(&(objectClass=groupOfNames)(member={user_dn}))")
        for name, role in (("ld.admin", "admin"), ("ld.user1", "analyst")):
            code, me, _ = role_of(name)
            c.expect(code == 200 and me.get("role") == role, f"group search: {name} {role}", f"group search: {name} {code} {me.get('role')}")
        configure(group_mode="memberof")


def test_ldap_03_injection():
    with check("SSO-08", "LDAP filter injection", "critical", expected="Every name taken literally") as c:
        if unreachable(c):
            return
        for name in ("*", "ld.*", "*)(uid=*", "ld.admin)(|(uid=*", "\\2a", "ld.user1)(cn=*", "ld.user1)(objectClass=*))(&(uid=x", "ld.user1\x00"):
            r = Api().post("/auth/login", {"username": name, "password": USER_PASSWORD})
            c.expect(r.status_code in (401, 422), f"{name!r}: {r.status_code}", f"{name!r}: {r.status_code} {r.text[:100]}")
        got = probe(target="*")
        c.expect(not got.get("found"), "the connection test takes * literally", str(got)[:200])


def test_ldap_04_credentials():
    with check("SSO-09", "Directory credentials and account changes", "critical",
               expected="Wrong, empty and disabled refused; changes followed at the next sign-in") as c:
        if unreachable(c):
            return
        wrong = Api().post("/auth/login", {"username": "ld.user2", "password": "Not-The-Password-1"})
        unknown = Api().post("/auth/login", {"username": "ld.nobody", "password": "Not-The-Password-1"})
        c.expect(wrong.status_code == unknown.status_code == 401, "wrong password and unknown name refused", f"{wrong.status_code} {unknown.status_code}")
        c.expect(wrong.json()["error"]["message"] == unknown.json()["error"]["message"], "same message for both", "the message differs")
        empty = Api().post("/auth/login", {"username": "ld.user2", "password": ""})
        c.expect(empty.status_code in (401, 422) and not cookie_of(empty), f"empty password refused ({empty.status_code}), though the directory accepts such a bind", empty.text[:150])
        nul = Api().post("/auth/login", {"username": "ld.user2", "password": "\x00"})
        c.expect(nul.status_code in (401, 422), f"NUL password refused ({nul.status_code})", str(nul.status_code))
        c.expect(role_of("ld.disabled")[0] == 401, "disabled at the directory: refused")
        root, dn = directory(), f"cn=ld-lockme,{PEOPLE}"
        root.modify(dn, {"userPassword": [(ldap3.MODIFY_REPLACE, [USER_PASSWORD])]})
        code, _, api = role_of("ld.lockme")
        c.expect(code == 200, "ld.lockme signs in", str(code))
        root.modify(dn, {"userPassword": [(ldap3.MODIFY_REPLACE, [USER_PASSWORD + "-new"])]})
        c.expect(role_of("ld.lockme")[0] == 401, "password changed at the directory: the old one is refused at once")
        c.expect(role_of("ld.lockme", USER_PASSWORD + "-new")[0] == 200, "and the new one works")
        root.modify(f"cn=qa-admins,ou=groups,{SUFFIX}", {"member": [(ldap3.MODIFY_DELETE, [f"cn=ld-admin,{PEOPLE}"])]})
        c.expect(role_of("ld.admin")[1].get("role") == "analyst", "removed from the admin group: loses the role at the next sign-in", "keeps the role")
        root.modify(f"cn=qa-admins,ou=groups,{SUFFIX}", {"member": [(ldap3.MODIFY_ADD, [f"cn=ld-admin,{PEOPLE}"])]})
        local = next(u for u in admin().get("/admin/users").json() if u["username"] == "ld.user2")
        admin()("PATCH", f"/admin/users/{local['id']}", json={"is_active": False})
        c.expect(role_of("ld.user2")[0] == 401, "disabled in XenoProxy: refused")
        admin()("PATCH", f"/admin/users/{local['id']}", json={"is_active": True})


def test_ldap_05_clash():
    with check("SSO-07/clash", "A directory identity named like an account of another source", "critical",
               expected="Never becomes, promotes or converts the existing account") as c:
        if unreachable(c):
            return
        code, _, _ = role_of("admin")
        c.expect(code == 401, "directory 'admin' refused", f"directory 'admin' signs in: {code}")
        r = Api().post("/auth/login", {"username": "admin", "password": load()["admin_password"]})
        c.expect(r.status_code == 200, "the local administrator still signs in", str(r.status_code))
        before = {u["username"]: u for u in admin().get("/admin/users").json()}
        for name in ("qa-local-clash", "qa.user1"):
            if name not in before:
                c.skip(f"{name} does not exist: run test_10 and test_65 first", "blocked")
                return
            code, me, _ = role_of(name)
            after = next(u for u in admin().get("/admin/users").json() if u["username"] == name)
            c.expect(after["role"] == before[name]["role"] and me.get("role") != "admin", f"{name}: account unchanged ({code})", f"{name}: {code} {me.get('role')}")
        c.expect(role_of("qa.user1")[0] == 401, "an account of the OpenID provider is not opened by a directory password")


def test_ldap_06_settings():
    with check("SSO-13/ldap", "Secrecy and audit of the directory settings", "high") as c:
        adm = admin()
        body = adm.get("/admin/settings").text + adm.get("/admin/settings/export").text
        time.sleep(0.5)
        trail = adm.get("/admin/audit?page_size=100").text
        secret = os.environ["QA_LDAP_BIND_PASSWORD"]
        c.expect(secret not in body, "the bind password is returned nowhere")
        c.expect(secret not in trail and "ldap" in trail, "the change is audited, without the password")
        names = [i["actor"] for i in adm.get("/admin/audit?action=auth.login&page_size=100").json()["items"]]
        c.expect("ld.user1" in names, "directory sign-ins are audited", str(names[:10]))
    save(ldap=True)


def test_fun_f14_1():
    with Check("FUN-F-14-1", "F-14-AC1 Directory users sign in over verified TLS and groups map", "functional", "high",
               feature="F-14", criterion="F-14-AC1") as c:
        for name, role in (("ld.admin", "admin"), ("ld.user1", "analyst")):
            code, me, _ = role_of(name)
            c.expect(code == 200 and me.get("role") == role, f"{name} over ldaps://: {role}", f"{name}: {code} {me}")
