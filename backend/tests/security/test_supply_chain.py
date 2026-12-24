"""Every Python package an image installs comes from a hashed lockfile."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[3]
PIN = re.compile(r"^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==([^\s;]+)", re.MULTILINE)


def _name(raw: str) -> str:
    return re.sub(r"[-_.]+", "-", raw).lower()


def _pins(text: str) -> dict[str, str]:
    return {_name(name): version for name, version in PIN.findall(text)}


def _locked(path: str) -> dict[str, str]:
    return _pins((ROOT / path).read_text(encoding="utf-8"))


@pytest.mark.parametrize("dockerfile", ["backend/Dockerfile", "screenshot/Dockerfile"])
def test_images_install_only_hashed_requirements(dockerfile: str) -> None:
    text = (ROOT / dockerfile).read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    installs = re.findall(r"pip install[^&\n]*(?:\\\n[^&\n]*)*", code)
    assert installs
    assert [line for line in installs if "--require-hashes" not in line] == []


@pytest.mark.parametrize(
    "lockfile",
    [
        "backend/requirements.lock",
        "backend/requirements-dev.lock",
        "backend/requirements-audit.lock",
        "screenshot/requirements.lock",
    ],
)
def test_every_locked_package_has_a_hash(lockfile: str) -> None:
    text = (ROOT / lockfile).read_text(encoding="utf-8")
    entries = re.split(r"^(?=[A-Za-z0-9])", text, flags=re.MULTILINE)[1:]
    assert entries
    assert [entry.split()[0] for entry in entries if "--hash=sha256:" not in entry] == []


def test_the_lockfiles_follow_the_declared_versions() -> None:
    project = tomllib.loads((ROOT / "backend/pyproject.toml").read_text(encoding="utf-8"))
    runtime = _pins("\n".join(project["project"]["dependencies"]))
    development = _pins("\n".join(project["project"]["optional-dependencies"]["dev"]))
    locked, locked_dev = (
        _locked("backend/requirements.lock"),
        _locked("backend/requirements-dev.lock"),
    )
    assert runtime.items() <= locked.items()
    assert (runtime | development).items() <= locked_dev.items()
    # The suite must exercise the versions that ship.
    assert locked.items() <= locked_dev.items()


def test_the_runtime_does_not_ship_the_tools() -> None:
    assert (
        not {"pip-audit", "bandit", "pytest", "ruff"} & _locked("backend/requirements.lock").keys()
    )
