"""Turning the groups a provider reports into XenoProxy groups and a role."""

from __future__ import annotations

from app.services.group_mapping import normalise


def test_a_distinguished_name_reads_as_its_group_name() -> None:
    """A directory reports a DN; an administrator maps the name they know."""
    assert normalise("cn=soc-leads,ou=groups,dc=example,dc=com") == "soc-leads"
    assert normalise("CN=SOC-Leads,OU=Groups,DC=example,DC=com") == "soc-leads"


def test_comparison_ignores_case_and_surrounding_space() -> None:
    """A directory writes `Analysts`, an OIDC claim writes `analysts`."""
    assert normalise("  Analysts ") == "analysts"
    assert normalise("ANALYSTS") == normalise("analysts")


def test_a_plain_name_is_left_alone() -> None:
    assert normalise("soc_admins") == "soc_admins"
    # A single `=` without a comma is not a DN, so nothing is stripped.
    assert normalise("team=blue") == "team=blue"


class _Group:
    def __init__(self, *names: str) -> None:
        self.playbook_names = list(names)


class _Account:
    def __init__(self, role, *groups: _Group) -> None:
        self.role = role
        self.groups = list(groups)


def test_playbook_limits_are_the_union_of_the_groups() -> None:
    from app.models.user import Role
    from app.services.group_mapping import allowed_playbooks

    user = _Account(Role.ANALYST, _Group("triage"), _Group("phishing"), _Group())
    assert allowed_playbooks(user) == {"triage", "phishing"}


def test_no_group_naming_a_playbook_restricts_nothing() -> None:
    from app.models.user import Role
    from app.services.group_mapping import allowed_playbooks

    assert allowed_playbooks(_Account(Role.ANALYST, _Group())) is None
    assert allowed_playbooks(_Account(Role.ANALYST)) is None


def test_administrators_are_never_limited() -> None:
    from app.models.user import Role
    from app.services.group_mapping import allowed_playbooks

    assert allowed_playbooks(_Account(Role.ADMIN, _Group("triage"))) is None


def test_oidc_groups_claim_accepts_lists_strings_and_nested_paths() -> None:
    from app.services.oidc import extract_groups

    assert extract_groups({"groups": ["a", "b"]}, "groups") == ["a", "b"]
    assert extract_groups({"groups": "a, b c"}, "groups") == ["a", "b", "c"]
    assert extract_groups({"realm_access": {"roles": ["r1"]}}, "realm_access.roles") == ["r1"]
    assert extract_groups({"roles": ["x"]}, "groups") == ["x"]
    assert extract_groups({"groups": 3}, "groups") == []
