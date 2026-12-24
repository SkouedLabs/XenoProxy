"""Graph enrichers: lookups made for an investigation graph rather than for a verdict.

An analyzer answers "is this malicious?" and belongs to the scan page. An enricher
answers "what is related to this?" about a node (a user name, an organisation, an AS, a
page) and only ever adds nodes and relations. They live here, outside the plugin
registry, so the scan page, the playbooks and the plugin administration never list them.
"""

from __future__ import annotations

from app.enrichers.base import (
    ENRICHERS,
    Enricher,
    EnricherError,
    execute,
    get,
    supporting,
)


def load() -> dict[str, Enricher]:
    """Import every enricher module once and return the registry."""
    from app.enrichers import (  # noqa: F401
        active,
        fingerprints,
        identity,
        keyed,
        local,
        network,
        organisations,
        pivots,
        wallets,
    )

    return ENRICHERS


__all__ = ["ENRICHERS", "Enricher", "EnricherError", "execute", "get", "load", "supporting"]
