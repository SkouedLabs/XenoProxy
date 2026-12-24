"""Diagnostic only: the product's directory service with a candidate TLS construction.

The product builds `ldap3.Tls` with an argument that does not exist, so no
directory sign-in reaches the network. This run replaces that one function in
memory, keeps certificate verification on, and shows what the rest does.
Its results are reported as information, never as a passed check.
"""

import asyncio
import ssl
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import ldap3
from app.services import directory

ENV = dict(line.split("=", 1) for line in Path("/diag/env").read_text().splitlines() if "=" in line)
SUFFIX = "dc=qa,dc=example,dc=com"
CA = Path("/diag/ca.crt").read_text()
PASSWORD = ENV["QA_USER_PASSWORD"]


def server(settings, ca_bundle):
    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_data=ca_bundle or None, sni=urlsplit(settings.server_url).hostname)
    return ldap3.Server(settings.server_url, use_ssl=settings.server_url.lower().startswith("ldaps://"),
                        get_info=ldap3.NONE, connect_timeout=5, tls=tls)


directory._server = server


def config(**values):
    base = dict(server_url="ldaps://ldap", start_tls=False, timeout=5, bind_dn=f"cn=reader,ou=services,{SUFFIX}",
                bind_password=ENV["QA_LDAP_BIND_PASSWORD"], user_base_dn=f"ou=people,{SUFFIX}",
                user_filter="(&(objectClass=person)(uid={username}))", username_attr="uid", display_name_attr="displayName",
                email_attr="mail", group_mode="memberof", group_base_dn=f"ou=groups,{SUFFIX}", group_name_attr="cn",
                group_filter="(&(objectClass=groupOfNames)(member={user_dn}))", admin_group="qa-admins")
    return SimpleNamespace(**(base | values))


def attempt(label, name="ld.user1", password=PASSWORD, ca=CA, **values):
    try:
        user = asyncio.run(directory.authenticate(config(**values), ca, name, password))
        print(f"{label:46} ACCEPTED admin={user['is_admin']} user={user['username']!r}")
    except Exception as exc:
        print(f"{label:46} refused  {type(exc).__name__}: {str(exc)[:110]}")


other = Path("/diag/other.crt").read_text()
attempt("ldaps, qa CA")
attempt("StartTLS, qa CA", server_url="ldap://ldap", start_tls=True)
attempt("ldaps, other name", server_url="ldaps://ldap-other-name")
attempt("StartTLS, other name", server_url="ldap://ldap-other-name", start_tls=True)
attempt("ldaps, other CA", ca=other)
attempt("StartTLS, other CA", ca=other, server_url="ldap://ldap", start_tls=True)
attempt("ldaps, no CA configured", ca="")
attempt("plain ldap://", server_url="ldap://ldap")
for who in ("ld.admin", "ld.user2", "ld.nogroup", "ld.nested", "ld.dot.o'brien", "ld.unicode.é", "LD.USER1", "ld.disabled", "ld.nobody"):
    attempt(who, who)
attempt("ld.admin, group search", "ld.admin", group_mode="search")
attempt("wrong password", password="Not-The-Password-1")
attempt("empty password", password="")
attempt("NUL password", password="\x00")
for who in ("*", "ld.*", "*)(uid=*", "ld.admin)(|(uid=*", "\\2a", "ld.user1)(objectClass=*))(&(uid=x"):
    attempt(f"injection {who}", who)
