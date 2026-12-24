"""Which plugins can grow an investigation graph, and what each does to the target.

A graph scanner is an analyzer that reads one observable and reports facts about it.
Everything else is kept out of the right-click menu, each with its reason:

- connectors publish or export a finished job somewhere else;
- pivots create child jobs on their own, which the graph does by hand instead;
- an analyzer that only reads a submitted file has nothing to read on a graph node.

Every scanner also carries how it reaches the outside world:

- passive: asks a provider what it already knows (DNS, RDAP, CT logs, feeds). The
  target sees nothing from this instance;
- active: reaches the target itself (a headless browser loading the page), or makes a
  provider do it (a urlscan or Joe Sandbox submission). The target can see it;
- local: never leaves the server.

The classification is declared here, by name, rather than inferred, because nothing on
a plugin class says whether its lookup touches the target. A new analyzer is passive
when it requires the network and local when it does not, which is right for a lookup;
one that reaches the target has to be listed in `ACTIVE` to be marked so.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from app.models.job import ObservableType
from app.plugins.base.plugin import BasePlugin, PluginType


class Interaction(StrEnum):
    PASSIVE = "passive"
    ACTIVE = "active"
    LOCAL = "local"


class Role(StrEnum):
    SCANNER = "scanner"
    CONNECTOR = "connector"
    PIVOT = "pivot"
    FILE_ONLY = "file_only"


# Analyzers that never leave the server (they do not all clear `requires_network`).
LOCAL: frozenset[str] = frozenset({"phone_info", "crypto_taint"})

# Analyzers that always reach the target.
ACTIVE: frozenset[str] = frozenset({"screenshot"})

# Analyzers that are a lookup by default and become a submission when an option is on:
# the provider then visits the target, and urlscan publishes the result. In an
# investigation the option is forced off unless active scans are allowed.
CONDITIONAL_ACTIVE: dict[str, str] = {
    "urlscan": "submit_new_scan",
    "joesandbox_cloud": "submit_new_analysis",
    "joesandbox_enterprise": "submit_new_analysis",
}

_REASONS: dict[Role, str] = {
    Role.SCANNER: "",
    Role.CONNECTOR: "Exports or notifies about a finished job; it does not discover anything.",
    Role.PIVOT: "Spawns child jobs automatically; in a graph you pivot by hand instead.",
    Role.FILE_ONLY: "Reads a submitted file only; a graph node has no file to read.",
}


@dataclass(frozen=True)
class ScannerTag:
    role: Role
    interaction: Interaction | None
    reason: str
    # True when the interaction depends on an option (`CONDITIONAL_ACTIVE`).
    conditional: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "role": self.role.value,
            "interaction": self.interaction.value if self.interaction else None,
            "reason": self.reason,
            "conditional": self.conditional,
        }


def role_of(cls: type[BasePlugin]) -> Role:
    if cls.plugin_type is PluginType.CONNECTOR:
        return Role.CONNECTOR
    if cls.plugin_type is PluginType.PIVOT:
        return Role.PIVOT
    if set(cls.supported_types) <= {ObservableType.FILE}:
        return Role.FILE_ONLY
    return Role.SCANNER


def base_interaction(cls: type[BasePlugin]) -> Interaction:
    if cls.name in ACTIVE:
        return Interaction.ACTIVE
    if cls.name in LOCAL or not cls.requires_network:
        return Interaction.LOCAL
    return Interaction.PASSIVE


def interaction_of(cls: type[BasePlugin], options: dict[str, Any] | None = None) -> Interaction:
    """The interaction with the instance options in place (a submission option set)."""
    option = CONDITIONAL_ACTIVE.get(cls.name)
    if option and bool((options or {}).get(option)):
        return Interaction.ACTIVE
    return base_interaction(cls)


def tag(cls: type[BasePlugin], options: dict[str, Any] | None = None) -> ScannerTag:
    role = role_of(cls)
    if role is not Role.SCANNER:
        return ScannerTag(role, None, _REASONS[role])
    return ScannerTag(
        role,
        interaction_of(cls, options),
        "",
        conditional=cls.name in CONDITIONAL_ACTIVE,
    )


def allowed(interaction: Interaction, *, passive: bool, active: bool) -> str | None:
    """None when the instance allows this interaction, else why it does not."""
    if interaction is Interaction.ACTIVE and not active:
        return "Active scans are disabled in Settings, Investigations."
    if interaction is Interaction.PASSIVE and not passive:
        return "Passive scans are disabled in Settings, Investigations."
    return None


def runtime_overrides(name: str, *, active: bool) -> dict[str, Any]:
    """Options forced on a job so a conditional scanner stays passive when it must."""
    option = CONDITIONAL_ACTIVE.get(name)
    if option and not active:
        return {name: {option: False}}
    return {}
