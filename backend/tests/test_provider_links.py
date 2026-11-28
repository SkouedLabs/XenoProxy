"""Every provider link must be a bare URL: hints live in `credential_hint`."""

from __future__ import annotations

import re

from app.plugins import load_all
from app.plugins.base.registry import iter_plugins

_BARE_URL = re.compile(r"^https?://[^\s()]+$")


def test_credential_urls_are_bare_links() -> None:
    load_all()
    bad = []
    for plugin in iter_plugins():
        provider = plugin.provider
        if provider.credential_url and not _BARE_URL.match(provider.credential_url):
            bad.append((plugin.name, provider.credential_url))
    assert not bad
