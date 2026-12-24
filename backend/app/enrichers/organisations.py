"""French companies and their officers, from the State's open directory (SIRENE, RNE).

`recherche-entreprises.api.gouv.fr` is public, needs no key and only holds what the law
publishes. Officers' birth dates are dropped: the graph has no use for them.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from app.enrichers.base import Context, clean, enricher, fetch_json

_API = "https://recherche-entreprises.api.gouv.fr/search"
MAX_OFFICERS = 20
MAX_COMPANIES = 10


def _coordinate(value: object) -> float | None:
    try:
        return round(float(str(value)), 6)
    except ValueError:
        return None


def _describe(ctx: Context, company: dict[str, Any], parent: str | None) -> None:
    """The company's seat and officers, linked to `parent` (or to the starting node)."""
    seat = company.get("siege") or {}
    lat, lon = _coordinate(seat.get("latitude")), _coordinate(seat.get("longitude"))
    ctx.add("location", seat.get("adresse"), "registered_at", parent=parent, lat=lat, lon=lon)
    for officer in (company.get("dirigeants") or [])[:MAX_OFFICERS]:
        if not isinstance(officer, dict):
            continue
        role = clean(officer.get("qualite"))
        if officer.get("type_dirigeant") == "personne morale":
            ctx.add(
                "organization",
                officer.get("denomination"),
                "officer",
                parent=parent,
                role=role,
                siren=clean(officer.get("siren")),
            )
        else:
            # "MARIE JEANNE" and "DUPONT (DURAND)": usual first name, birth name.
            first = clean(officer.get("prenoms")).split(" ")[0]
            last = clean(officer.get("nom")).split(" (")[0]
            ctx.add(
                "person", f"{first} {last}".strip().title(), "officer", parent=parent, role=role
            )


def _facts(company: dict[str, Any]) -> dict[str, Any]:
    return {
        "siren": clean(company.get("siren")),
        "legal_name": clean(company.get("nom_raison_sociale") or company.get("nom_complet")),
        "created": clean(company.get("date_creation")),
        "closed": clean(company.get("date_fermeture")),
        "activity_code": clean(company.get("activite_principale")),
        "active": {"A": "yes", "C": "no"}.get(str(company.get("etat_administratif")), ""),
        "establishments": company.get("nombre_etablissements"),
    }


async def _search(query: str) -> list[dict[str, Any]]:
    body = await fetch_json(f"{_API}?q={quote(query, safe='')}&per_page={MAX_COMPANIES}")
    results = body.get("results") if isinstance(body, dict) else None
    return [item for item in results or [] if isinstance(item, dict)]


@enricher(
    "sirene_company",
    "French company record",
    "Registration, seat and officers of a French company, by name, SIREN or SIRET "
    "(recherche-entreprises.api.gouv.fr).",
    kinds={"organization"},
)
async def sirene_company(ctx: Context) -> None:
    # A node proposed below reads "NAME (123456789)": the number alone is exact.
    numbered = re.search(r"\((\d{9})\)\s*$", ctx.value)
    query = numbered.group(1) if numbered else ctx.value
    companies = await _search(query)
    if not companies:
        ctx.headline = "No French company under this name"
        return
    wanted = clean(query).casefold().replace(" ", "")
    exact = [
        c
        for c in companies
        if wanted
        in {
            clean(c.get("siren")),
            clean(c.get("nom_raison_sociale")).casefold().replace(" ", ""),
            clean(c.get("nom_complet")).casefold().replace(" ", ""),
        }
    ]
    if len(exact) == 1 or len(companies) == 1:
        company = (exact or companies)[0]
        ctx.facts.update(_facts(company))
        ctx.headline = f"SIREN {clean(company.get('siren'))}"
        _describe(ctx, company, None)
        return
    # A name shared by several companies: propose them, do not pick one for the analyst.
    for company in companies:
        name, siren = clean(company.get("nom_complet")), clean(company.get("siren"))
        ctx.add("organization", f"{name} ({siren})", "possible_match", **_facts(company))
    ctx.headline = f"{len(companies)} companies match; none is certain"


@enricher(
    "sirene_officer",
    "Person to French companies",
    "French companies declaring an officer of this name. Homonyms are common "
    "(recherche-entreprises.api.gouv.fr).",
    kinds={"person"},
)
async def sirene_officer(ctx: Context) -> None:
    words = {w.casefold() for w in clean(ctx.value).split()}
    for company in await _search(ctx.value):
        for officer in company.get("dirigeants") or []:
            held = clean(officer.get("nom")) + " " + clean(officer.get("prenoms"))
            if words and words <= {w.strip("()").casefold() for w in held.split()}:
                ctx.add(
                    "organization",
                    clean(company.get("nom_complet")),
                    "possible_officer_of",
                    role=clean(officer.get("qualite")),
                    **_facts(company),
                )
                break
