"""The edge file as shipped, and with its TLS block enabled the way the guide says."""

from __future__ import annotations

import re
from pathlib import Path

NGINX = (Path(__file__).resolve().parents[2] / "deploy/nginx/nginx.conf").read_text("utf-8")


def _active(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.strip().startswith("#"))


def _tls_block() -> str:
    match = re.search(r"^ *# listen 8443 ssl;\n(?: *#.*\n)+", NGINX, re.MULTILINE)
    assert match, "the TLS block is gone"
    return re.sub(r"^( *)# ?", r"\1", match.group(0), flags=re.MULTILINE)


def test_plain_http_is_served_until_tls_is_enabled() -> None:
    assert "return 308" not in _active(NGINX)
    assert "8443" not in _active(NGINX)


def test_enabling_tls_redirects_plain_http() -> None:
    block = _tls_block()
    assert re.search(
        r"if \(\$redirect_to_https\) \{\s*return 308 https://\$host\$request_uri;\s*\}", block
    )


def test_the_health_probe_is_not_redirected() -> None:
    mapping = re.search(r"map \S+ \$redirect_to_https \{(.*?)\}", _active(NGINX), re.DOTALL)
    assert mapping
    assert re.search(r'"http:127\.0\.0\.1:localhost"\s+0;', mapping.group(1))
    assert re.search(r"~\^http:\s+1;", mapping.group(1))
