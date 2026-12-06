"""Imported reference lists (Tranco, NSRL): parsing, matching and the Xeno-Score veto."""

from __future__ import annotations

import zipfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.models.job import PluginKind, ReportStatus
from app.services import external_lists
from app.services.settings_sections import XenoScoreSettings
from app.services.xeno_score import compute

NOW = datetime(2026, 1, 1, tzinfo=UTC)
MD5 = "d41d8cd98f00b204e9800998ecf8427e"
SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"


@pytest.fixture
def lists_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(external_lists, "base_dir", lambda: tmp_path / "score_lists")
    (tmp_path / "score_lists" / external_lists.IMPORT_DIR).mkdir(parents=True)
    return tmp_path / "score_lists"


def _write(folder: Path, name: str, text: str) -> Path:
    path = folder / external_lists.IMPORT_DIR / name
    path.write_text(text, encoding="utf-8")
    return path


def _report(name: str, verdict: str) -> Any:
    return SimpleNamespace(
        plugin_name=name,
        plugin_type=PluginKind.ANALYZER,
        status=ReportStatus.SUCCESS,
        summary_data={"verdict": verdict},
        finished_at=NOW,
        created_at=NOW,
        from_cache=False,
    )


def test_tranco_keeps_only_the_top_ranks(lists_dir: Path) -> None:
    source = _write(
        lists_dir,
        "tranco.csv",
        "rank,domain\n1,google.com\n2,example.org\n3,rare.example.net\n",
    )
    result = external_lists.import_file("tranco", source, top_n=2)
    assert result["entries"] == 2
    assert external_lists.match("tranco", "google.com", "domain") == "google.com"
    assert external_lists.match("tranco", "rare.example.net", "domain") is None


def test_tranco_matches_the_exact_host_and_ignores_a_leading_www(lists_dir: Path) -> None:
    source = _write(lists_dir, "tranco.csv", "1,github.io\n2,example.com\n")
    external_lists.import_file("tranco", source, top_n=10)
    # A sub-domain of a ranked host is not trusted because its parent is ranked.
    assert external_lists.match("tranco", "evil.github.io", "domain") is None
    assert external_lists.match("tranco", "www.example.com", "domain") == "example.com"
    assert external_lists.match("tranco", "https://example.com/login", "url") == "example.com"


def test_tranco_is_not_applied_to_hashes(lists_dir: Path) -> None:
    source = _write(lists_dir, "tranco.csv", "1,example.com\n")
    external_lists.import_file("tranco", source, top_n=10)
    assert external_lists.match("tranco", "example.com", "hash") is None


def test_nsrl_accepts_csv_and_plain_digests(lists_dir: Path) -> None:
    source = _write(
        lists_dir,
        "nsrl.csv",
        f'"SHA-1","MD5","FileName"\n"{SHA1.upper()}","{MD5}","notepad.exe"\n',
    )
    external_lists.import_file("nsrl", source)
    assert external_lists.match("nsrl", SHA1, "file") == SHA1
    assert external_lists.match("nsrl", MD5, "hash") == MD5
    assert external_lists.match("nsrl", "0" * 64, "hash") is None
    # NSRL is about files, not domains.
    assert external_lists.match("nsrl", SHA1, "domain") is None


def test_zip_archive_is_read_from_its_first_text_member(lists_dir: Path) -> None:
    archive = lists_dir / external_lists.IMPORT_DIR / "tranco.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("top-1m.csv", "1,example.com\n")
    external_lists.import_file("tranco", archive, top_n=5)
    assert external_lists.match("tranco", "example.com", "domain") == "example.com"


def test_reimport_replaces_the_previous_list(lists_dir: Path) -> None:
    external_lists.import_file("tranco", _write(lists_dir, "a.csv", "1,old.example\n"), top_n=5)
    external_lists.import_file("tranco", _write(lists_dir, "b.csv", "1,new.example\n"), top_n=5)
    assert external_lists.match("tranco", "old.example", "domain") is None
    assert external_lists.match("tranco", "new.example", "domain") == "new.example"


def test_status_reports_loaded_lists_and_waiting_files(lists_dir: Path) -> None:
    _write(lists_dir, "pending.csv", "1,example.com\n")
    before = external_lists.status()
    assert all(not item["loaded"] for item in before["lists"])
    assert before["import_files"] == ["pending.csv"]
    external_lists.import_file("tranco", _write(lists_dir, "t.csv", "1,example.com\n"), top_n=5)
    loaded = {item["id"]: item for item in external_lists.status()["lists"]}
    assert loaded["tranco"]["loaded"] and loaded["tranco"]["entries"] == 1
    assert not loaded["nsrl"]["loaded"]


def test_clear_empties_one_list(lists_dir: Path) -> None:
    external_lists.import_file("tranco", _write(lists_dir, "t.csv", "1,example.com\n"), top_n=5)
    external_lists.clear("tranco")
    assert external_lists.match("tranco", "example.com", "domain") is None


def test_missing_database_is_no_veto(lists_dir: Path) -> None:
    assert external_lists.match("tranco", "example.com", "domain") is None
    assert external_lists.status()["lists"][0]["loaded"] is False


@pytest.mark.parametrize("name", ["../secret.txt", "a/b.csv", "..", ".hidden", ""])
def test_import_names_stay_inside_the_folder(lists_dir: Path, name: str) -> None:
    with pytest.raises(ValueError):
        external_lists.resolve_import_file(name)


def test_missing_file_is_not_found(lists_dir: Path) -> None:
    with pytest.raises(FileNotFoundError):
        external_lists.resolve_import_file("absent.csv")


def test_top_n_is_bounded(lists_dir: Path) -> None:
    source = _write(lists_dir, "t.csv", "1,example.com\n")
    with pytest.raises(ValueError):
        external_lists.import_file("tranco", source, top_n=0)


def test_both_lists_are_off_by_default() -> None:
    cfg = XenoScoreSettings()
    assert cfg.tranco_veto is False
    assert cfg.nsrl_veto is False


def test_tranco_veto_forces_zero_when_enabled(lists_dir: Path) -> None:
    external_lists.import_file("tranco", _write(lists_dir, "t.csv", "1,example.com\n"), top_n=5)
    cfg = XenoScoreSettings(tranco_veto=True, default_reliability=100)
    result = compute(
        [_report("virustotal", "malicious")],
        cfg,
        observable="example.com",
        observable_type="domain",
        now=NOW,
    )
    assert result.malicious_score == 0
    applied = [veto for veto in result.explanation.vetoes if veto.applied]
    assert [veto.kind for veto in applied] == ["external_list"]
    assert applied[0].matched == "example.com"


def test_tranco_veto_is_ignored_when_switched_off(lists_dir: Path) -> None:
    external_lists.import_file("tranco", _write(lists_dir, "t.csv", "1,example.com\n"), top_n=5)
    cfg = XenoScoreSettings(tranco_veto=False)
    result = compute(
        [_report("virustotal", "malicious")],
        cfg,
        observable="example.com",
        observable_type="domain",
        now=NOW,
    )
    # VirusTotal's own reliability (90), with no veto applied.
    assert result.malicious_score == 90
    assert not [veto for veto in result.explanation.vetoes if veto.kind == "external_list"]


def test_hard_block_wins_over_an_imported_list(lists_dir: Path) -> None:
    external_lists.import_file("tranco", _write(lists_dir, "t.csv", "1,example.com\n"), top_n=5)
    cfg = XenoScoreSettings(
        tranco_veto=True,
        default_reliability=100,
        hardlist=[{"value": "example.com", "match": "exact", "label": "C2", "note": ""}],
    )
    result = compute(
        [_report("virustotal", "clean")],
        cfg,
        observable="example.com",
        observable_type="domain",
        now=NOW,
    )
    assert result.malicious_score == 100
    external = [veto for veto in result.explanation.vetoes if veto.kind == "external_list"]
    assert external and not external[0].applied


def test_a_second_import_of_the_same_list_is_refused_while_one_runs(lists_dir: Path) -> None:
    assert external_lists.begin_import("nsrl") is True
    assert external_lists.begin_import("nsrl") is False
    assert external_lists.is_importing("nsrl")
    assert external_lists.status()["lists"][1]["importing"] is True
    external_lists.finish_import("nsrl")
    assert external_lists.begin_import("nsrl") is True
    external_lists.finish_import("nsrl")


def test_a_failed_background_import_is_reported_in_the_status(lists_dir: Path) -> None:
    import asyncio

    from app.api.v1 import xeno_lists

    bad = _write(lists_dir, "broken.csv", "1,example.com\n")
    external_lists.begin_import("tranco")
    asyncio.run(xeno_lists._run_import("tranco", bad, 0))  # top_n 0 is refused
    tranco = external_lists.status()["lists"][0]
    assert tranco["importing"] is False
    assert "top_n must be between" in (tranco["last_error"] or "")


def test_a_successful_background_import_clears_the_running_flag(lists_dir: Path) -> None:
    import asyncio

    from app.api.v1 import xeno_lists

    source = _write(lists_dir, "ok.csv", "1,example.com\n")
    external_lists.begin_import("tranco")
    asyncio.run(xeno_lists._run_import("tranco", source, 5))
    tranco = external_lists.status()["lists"][0]
    assert tranco["loaded"] is True
    assert tranco["importing"] is False and tranco["last_error"] is None
