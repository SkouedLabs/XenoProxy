"""Prepare a qualification run: throwaway secrets, test PKI, derived proxy file.

    python qualification/prepare.py

Writes only inside qualification/, and only files git ignores, except the proxy
configuration, which is derived from the shipped one by enabling its own
commented TLS block (nothing else changes).
"""

from __future__ import annotations

import re
import secrets
import subprocess  # noqa: S404 - developer tool, fixed arguments
from pathlib import Path

HERE = Path(__file__).resolve().parent
CA = HERE / "ca"

IMAGES = {
    "QA_RUNNER_BASE": "mcr.microsoft.com/playwright/python:v1.49.0-noble@sha256:"
    "35a390e70ab8ba7fbc909dc01af2329e287e89ccc8fb2f04a1a7ae94cacc5c30",
    "QA_KEYCLOAK_IMAGE": "quay.io/keycloak/keycloak:26.4@sha256:"
    "9409c59bdfb65dbffa20b11e6f18b8abb9281d480c7ca402f51ed3d5977e6007",
    "QA_LDAP_BASE": "docker.io/library/alpine:3.22@sha256:"
    "49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
}


def openssl(*arguments: str) -> None:
    subprocess.run(  # noqa: S603, S607
        ["openssl", *arguments], cwd=CA, check=True, capture_output=True
    )


def pki() -> None:
    CA.mkdir(exist_ok=True)
    for name, subject in (("ca", "qa test CA"), ("other-ca", "qa other CA")):
        openssl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "3", "-subj",
                f"/CN={subject}", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", f"{name}.key", "-out", f"{name}.crt")
    for host in ("keycloak", "proxy", "ldap"):
        (CA / f"{host}.ext").write_text(
            f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\n"
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
            "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n", newline="\n")
        openssl("req", "-newkey", "rsa:3072", "-nodes", "-subj", f"/CN={host}",
                "-keyout", f"{host}.key", "-out", f"{host}.csr")
        openssl("x509", "-req", "-in", f"{host}.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                "-CAcreateserial", "-days", "3", "-extfile", f"{host}.ext",
                "-out", f"{host}.crt")


def proxy() -> None:
    lines = (HERE.parent / "deploy/nginx/nginx.conf").read_text("utf-8").splitlines()
    out, inside = [], False
    for line in lines:
        if re.match(r"\s*# listen 8443 ssl;", line):
            inside = True
        if inside:
            if not line.strip().startswith("#"):
                inside = False
            else:
                line = re.sub(r"# ?", "", line, count=1)
        out.append(line.replace("server_name localhost xenoproxy.localhost;",
                                "server_name localhost xenoproxy.localhost proxy;"))
    (HERE / "nginx.qa.conf").write_text("\n".join(out) + "\n", "utf-8", newline="\n")


def main() -> None:
    client_secret = secrets.token_urlsafe(32)
    values = {
        "XENOPROXY_VERSION": "qa",
        "BACKEND_PUBLIC_URL": "https://proxy:8443",
        "XENOPROXY_ADMIN_PASSWORD": "Qa1!" + secrets.token_urlsafe(18),
        "QA_USER_PASSWORD": "Qa1!" + secrets.token_urlsafe(18),
        "QA_KEYCLOAK_ADMIN_PASSWORD": secrets.token_urlsafe(24),
        "QA_CLIENT_SECRET": client_secret,
        "QA_LDAP_ADMIN_PASSWORD": secrets.token_urlsafe(24),
        "QA_LDAP_BIND_PASSWORD": secrets.token_urlsafe(24),
        **IMAGES,
    }
    (HERE / ".env").write_text("".join(f"{k}={v}\n" for k, v in values.items()), newline="\n")
    (HERE / "auth/oidc_client_secret").write_text(client_secret, newline="\n")
    pki()
    proxy()


if __name__ == "__main__":
    main()
