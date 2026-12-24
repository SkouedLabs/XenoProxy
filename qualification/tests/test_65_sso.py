"""OpenID Connect against the throwaway Keycloak, through the TLS entry point."""

import html
import re
import socket
import ssl
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import os
from qa import CA, EDGE, Api, Check, admin, login, sensitive, USER_PASSWORD

KC = "https://keycloak:8443"
PW = os.environ["QA_USER_PASSWORD"]


def check(id, title, severity="medium", **kw):
    return Check(id, title, "sso", severity, **kw)


class Flow:
    def __init__(self, next="/"):
        self.http = httpx.Client(verify=CA, timeout=30)
        self.start = self.http.get(f"{EDGE}/api/v1/auth/oidc/start", params={"next": next}, headers={"X-Forwarded-For": "198.18.1.1"})
        self.url = self.start.headers.get("location", "")

    def callback_url(self, username, password=PW, url=None):
        """Sign in on the provider form and return the callback address, not followed."""
        page = self.http.get(url or self.url)
        action = html.unescape(re.search(r'action="([^"]+)"', page.text)[1])
        self.answer = self.http.post(action, data={"username": username, "password": password, "credentialId": ""})
        return self.answer.headers.get("location")

    def finish(self, url):
        r = self.http.get(url)
        cookie = next((re.match(r"__Host-session=([^;]+)", h)[1] for h in r.headers.get_list("set-cookie") if h.startswith("__Host-session=")), None)
        return r, Api(cookie)


def sign_in(name, **kw):
    f = Flow(**kw)
    url = f.callback_url(name)
    if not url:
        return None, None
    return f.finish(url)


def kc_admin():
    c = httpx.Client(verify=CA, timeout=30, base_url=KC)
    t = c.post("/realms/master/protocol/openid-connect/token", data={"grant_type": "password", "client_id": "admin-cli", "username": "qa-admin", "password": os.environ["QA_KEYCLOAK_ADMIN_PASSWORD"]}).json()["access_token"]
    c.headers["Authorization"] = "Bearer " + t
    return c


def test_sso_01():
    adm = admin()
    with check("SSO-01", "Provider certificate verification", "critical") as c:
        r = adm.post("/admin/settings/sections/oidc/test", {"values": {"issuer": KC + "/realms/qa", "client_id": "qa-app"}})
        c.expect(r.json().get("ok"), f"connection test with the qa CA: {r.json().get('detail')}", r.text[:300])
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=qa-runner", "-addext", "subjectAltName=DNS:qa-runner",
                        "-keyout", "/tmp/other.key", "-out", "/tmp/other.crt"], check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("/tmp/other.crt", "/tmp/other.key")
        raw = socket.create_server(("0.0.0.0", 9443)); raw.settimeout(20)
        def serve():
            try:
                conn, _ = raw.accept(); ctx.wrap_socket(conn, server_side=True).recv(10)
            except OSError:
                pass
        threading.Thread(target=serve, daemon=True).start()
        r = adm.post("/admin/settings/sections/network/test", {"values": {}, "target": "https://qa-runner:9443/"})
        c.expect(not r.json().get("ok") and "CERTIFICATE_VERIFY_FAILED" in r.text, "a server signed by another CA is refused", r.text[:250])
        raw.close()


def test_sso_02_04_12():
    with check("SSO-02", "Sign-in per identity (code flow, PKCE)", "high") as c:
        f = Flow()
        q = parse_qs(urlsplit(f.url).query)
        c.expect(q.get("code_challenge_method") == ["S256"] and q.get("nonce") and q.get("state"), "PKCE S256, state and nonce sent")
        for name, role in (("qa.admin", "admin"), ("qa.user1", "analyst"), ("qa.user2", "analyst"), ("qa.nogroup", "analyst")):
            r, api = sign_in(name)
            me = api.get("/auth/me").json()
            c.expect(r.status_code == 303 and me.get("role") == role, f"{name}: {role}", f"{name}: {r.status_code} {me}")
        r, api = sign_in("qa.admin")
        code = api.get("/admin/users").status_code
        c.expect(code == 200, "the directory administrator reaches administration; its second factor is left to the provider (documented setting)", str(code))


def test_sso_12():
    with check("SSO-12", "Provisioning of unknown users", expected="With auto_provision off, an unknown identity is refused") as c:
        adm = admin()
        r = adm("PUT", "/admin/settings/sections/oidc", json={"values": {"auto_provision": False}})
        c.expect(r.status_code == 200 and '"auto_provision":false' in adm.get("/admin/settings").text.replace(" ", ""), "auto_provision saved as false", r.text[:200])
        for u in adm.get("/admin/users").json():
            if u["username"] == "qa.nogroup":
                gone = sensitive()("DELETE", f"/admin/users/{u['id']}").status_code
                c.expect(gone == 200, "the account left by an earlier run is deleted", f"DELETE answered {gone}")
        r, api = sign_in("qa.nogroup")
        ok = api.get("/jobs").status_code
        adm("PUT", "/admin/settings/sections/oidc", json={"values": {"auto_provision": True}})
        c.expect(ok != 200, "an unknown identity is refused", "auto_provision is saved as false and has no effect: an unknown identity, in no mapped group, still gets an analyst account")


def test_sso_04():
    with check("SSO-04", "Changes at the provider") as c:
        f = Flow()
        c.expect(f.callback_url("qa.disabled") is None, "disabled at the provider: refused by the provider")
        kc = kc_admin()
        uid = kc.get("/admin/realms/qa/users", params={"username": "qa.admin", "exact": "true"}).json()[0]["id"]
        group = kc.get("/admin/realms/qa/groups").json()
        gid = next(g["id"] for g in group if g["name"] == "qa-admins")
        kc.delete(f"/admin/realms/qa/users/{uid}/groups/{gid}")
        _, api = sign_in("qa.admin")
        c.expect(api.get("/auth/me").json().get("role") == "analyst", "removed from the group: loses the role at the next sign-in")
        kc.put(f"/admin/realms/qa/users/{uid}/groups/{gid}")
        adm = admin()
        local = next(u for u in adm.get("/admin/users").json() if u["username"] == "qa.user2")
        adm("PATCH", f"/admin/users/{local['id']}", json={"is_active": False})
        r, api = sign_in("qa.user2")
        c.expect(not api.cookie or api.get("/auth/me").status_code == 401, "disabled in XenoProxy: no usable session")
        c.expect(r.status_code != 303, "and the sign-in says so", "disabled in XenoProxy: the callback still opens a session record, writes a successful auth.login in the audit trail and redirects as if signed in; every request then answers 401")
        adm("PATCH", f"/admin/users/{local['id']}", json={"is_active": True})


def test_sso_03():
    with check("SSO-03", "Protocol checks", "high") as c:
        f = Flow(); url = f.callback_url("qa.user1")
        r, _ = f.finish(re.sub(r"state=[^&]+", "state=tampered", url))
        c.expect(r.status_code == 401, "tampered state refused", str(r.status_code))
        good, api = f.finish(url)
        c.expect(good.status_code == 303 and api.cookie, "the right one works")
        g = Flow(); other = httpx.Client(verify=CA)
        r = other.get(url)
        c.expect(r.status_code == 401, "callback without the state cookie refused", str(r.status_code))
        # Reused code inside a fresh, valid flow.
        code = re.search(r"code=([^&]+)", url)[1]
        state = parse_qs(urlsplit(g.url).query)["state"][0]
        r, _ = g.finish(f"{EDGE}/api/v1/auth/oidc/callback?state={state}&code={code}")
        c.expect(r.status_code == 401, "reused code refused", str(r.status_code))
        # Code issued to another client of the same realm.
        h = Flow()
        url = h.callback_url("qa.user1", url=h.url.replace("client_id=qa-app", "client_id=qa-other"))
        r, _ = h.finish(url)
        c.expect(r.status_code == 401, "code of another client refused", str(r.status_code))
        k = Flow(); url = k.callback_url("qa.user1")
        for name in list(k.http.cookies.jar):
            if "oidc" in name.name and "next" not in name.name:
                name.value = name.value[:-4] + "abcd"
        r, _ = k.finish(url)
        c.expect(r.status_code == 401, "forged state cookie refused", str(r.status_code))
        r = Api().get("/auth/oidc/callback", params={"error": "access_denied", "state": "x"})
        c.expect(r.status_code < 500, f"provider error answer: {r.status_code}")


def test_sso_takeover():
    with check("SSO-02/clash", "A provider identity named like a local account", "critical",
               expected="Refused, as docs in auth.py state for LDAP: an identity from another source never becomes a local account") as c:
        adm = admin()
        for u in adm.get("/admin/users").json():
            if u["username"] == "qa-victim":
                adm("DELETE", f"/admin/users/{u['id']}")
        adm.post("/admin/users", {"username": "qa-victim", "password": USER_PASSWORD})
        victim, first = login("qa-victim", USER_PASSWORD)
        case = victim.post("/investigations", {"title": "private case of the local account"}).json()["id"]
        kc = kc_admin()
        kc.post("/admin/realms/qa/users", json={"username": "qa-victim", "enabled": True, "email": "qa-victim@example.com", "firstName": "x", "lastName": "y", "emailVerified": True,
                                                "credentials": [{"type": "password", "value": PW, "temporary": False}]})
        r, api = sign_in("qa-victim")
        same = api.cookie and api.get(f"/investigations/{case}").status_code == 200
        c.expect(not same, "refused", "the provider identity signs in AS the local account and reads its private case")
        again = login("qa-victim", USER_PASSWORD)[1].status_code
        c.expect(again == 200, "the local account still signs in with its password", f"and the local account is converted: its own password is now refused ({again})")


def test_sso_auth_14_redirect():
    with Check("AUTH-14", "Redirect after sign-in", "auth", "medium", expected="Only paths of the application") as c:
        for target in ("//evil.example", "https://evil.example", "/\\evil.example", "/\t/evil.example", "javascript:alert(1)", "/%5cevil.example"):
            f = Flow(next=target)
            if not f.url:
                c.expect(f.start.status_code < 500, f"{target!r}: refused at the start ({f.start.status_code})", f"{target!r}: {f.start.status_code}")
                continue
            r, _ = f.finish(f.callback_url("qa.user1"))
            loc = r.headers.get("location", "")
            # Browsers read a backslash as a slash and drop tabs.
            seen = loc.replace("\\", "/").replace("\t", "")
            c.expect(not seen.startswith("//") and "://" not in seen, f"{target!r} -> {loc!r}", f"{target!r}: Location {loc!r}, which a browser opens as https://evil.example")
        f = Flow(next="/jobs?tag=x")
        r, _ = f.finish(f.callback_url("qa.user1"))
        c.expect(r.headers["location"].endswith("/jobs?tag=x"), "a legitimate page is kept", r.headers["location"])


def test_sso_10_13():
    adm = admin()
    with check("SSO-10", "Settings pinned by the environment", "high") as c:
        r = adm("PUT", "/admin/settings/sections/oidc", json={"values": {"issuer": "https://evil.example"}})
        c.expect(r.status_code in (409, 422) and "pinned" in r.text, f"change refused: {r.status_code}", r.text[:150])
        body = adm.get("/admin/settings").text + adm.get("/admin/settings/export").text
        c.expect(os.environ["QA_CLIENT_SECRET"] not in body, "the client secret is returned nowhere")
        c.expect('"issuer"' in adm.get("/admin/settings").text, "the pinned value is visible")
    with check("SSO-13", "Audit of single sign-on settings", "low") as c:
        adm("PUT", "/admin/settings/sections/oidc", json={"values": {"label": "QA SSO"}})
        time.sleep(0.5)
        c.expect("oidc" in adm.get("/admin/audit").text, "the change is in the audit trail")
        c.expect("QA SSO" in Api().get("/auth/methods").text, "the label is used on the sign-in page")
