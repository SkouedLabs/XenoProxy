"""Known-good reference lists for the Xeno-Score veto: Tranco and NSRL, imported by hand.

The lists are optional and off by default. They serve installations that do not run
RefExposer, which is the other way to mark an observable as trusted.

- Tranco: a ranking of registrable domains by popularity (CSV `rank,domain`). The top
  N ranks are kept. A domain on it is a veto to 0 for domain and URL observables. The
  match is on the exact host, with a leading `www.` ignored, so a sub-domain of a popular
  host (for example `something.github.io`) is never trusted because its parent is ranked.
- NSRL: the NIST list of known software files, identified by SHA-1 and MD5 digests. The
  official RDS CSV and a plain one-digest-per-line file are both accepted. A digest on it
  is a veto to 0 for hash and file observables only.

The API never downloads anything. An administrator places the vendor file in the
`import` folder under `Settings.score_lists_dir` and imports it by name. Entries are
stored in a SQLite file in the same folder, so a lookup is one indexed read and the
lists never have to fit in memory. A missing file, or a list never imported, is no veto.

**Trust is not proof.** A popular domain can be compromised, and a known-good file can
still be malicious when it is a trojanised copy. The veto only lowers the score; it never
changes the job verdict, so an analyst still sees what the analyzers reported.
"""

from __future__ import annotations

import csv
import io
import re
import sqlite3
import threading
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.core.config import get_settings

IMPORT_DIR = "import"
DB_NAME = "xeno_lists.sqlite"
BATCH = 5000
MAX_TOP_N = 1_000_000
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HOST = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
_DIGEST = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
    list TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (list, value)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta (
    list TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    entries INTEGER NOT NULL,
    imported_at TEXT NOT NULL,
    top_n INTEGER
);
"""


@dataclass(frozen=True)
class ListSpec:
    id: str
    label: str
    kinds: tuple[str, ...]
    setting: str
    note: str


LISTS: dict[str, ListSpec] = {
    "tranco": ListSpec(
        id="tranco",
        label="Tranco top sites",
        kinds=("domain", "url"),
        setting="tranco_veto",
        note="Domain ranking (rank,domain CSV). The top N ranks are kept.",
    ),
    "nsrl": ListSpec(
        id="nsrl",
        label="NSRL known-good files",
        kinds=("hash", "file"),
        setting="nsrl_veto",
        note="NIST RDS CSV or one SHA-1/MD5/SHA-256 digest per line.",
    ),
}

_lock = threading.Lock()
# Imports in progress and the last failure per list, so a background import can be
# followed from the status endpoint. Kept in memory: a restart simply forgets them.
# A separate lock: `_lock` is held for the whole of an import, and the status must not wait.
_state_lock = threading.Lock()
_running: set[str] = set()
_last_error: dict[str, str] = {}


def spec_for(list_id: str) -> ListSpec | None:
    return LISTS.get(list_id)


def base_dir() -> Path:
    return Path(get_settings().score_lists_dir)


def db_path() -> Path:
    return base_dir() / DB_NAME


def import_dir() -> Path:
    return base_dir() / IMPORT_DIR


def _connect_read_only() -> sqlite3.Connection | None:
    path = db_path()
    if not path.is_file():
        return None
    try:
        return sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return None


def _candidates_for(value: str, kind: str) -> list[str]:
    """Names the list is checked under: the observable, and a URL's host without `www.`."""
    cleaned = value.strip().lower().rstrip(".")
    if not cleaned:
        return []
    names = [cleaned]
    if kind == "url":
        try:
            host = urlsplit(cleaned if "://" in cleaned else f"//{cleaned}").hostname
        except ValueError:
            host = None
        if host:
            names.insert(0, host.rstrip("."))
    result: list[str] = []
    for name in names:
        result.append(name)
        if name.startswith("www.") and len(name) > 4:
            result.append(name[4:])
    return list(dict.fromkeys(result))


def match(list_id: str, observable: str, kind: str) -> str | None:
    """The stored entry the observable matches, or None. Never raises on a missing list."""
    spec = spec_for(list_id)
    if spec is None or kind not in spec.kinds:
        return None
    names = _candidates_for(observable, kind)
    if not names:
        return None
    connection = _connect_read_only()
    if connection is None:
        return None
    try:
        for name in names:
            row = connection.execute(
                "SELECT 1 FROM entries WHERE list = ? AND value = ?", (list_id, name)
            ).fetchone()
            if row is not None:
                return name
        return None
    except sqlite3.Error:
        return None
    finally:
        connection.close()


def begin_import(list_id: str) -> bool:
    """Mark a list as importing. False when an import of that list is already running."""
    with _state_lock:
        if list_id in _running:
            return False
        _running.add(list_id)
        _last_error.pop(list_id, None)
        return True


def is_importing(list_id: str) -> bool:
    with _state_lock:
        return list_id in _running


def finish_import(list_id: str, error: str | None = None) -> None:
    with _state_lock:
        _running.discard(list_id)
        if error:
            _last_error[list_id] = error


def status() -> dict[str, Any]:
    """What is loaded for each list, and which files are waiting in the import folder."""
    loaded: dict[str, dict[str, Any]] = {}
    connection = _connect_read_only()
    if connection is not None:
        try:
            for row in connection.execute(
                "SELECT list, source, entries, imported_at, top_n FROM meta"
            ):
                loaded[row[0]] = {
                    "source": row[1],
                    "entries": row[2],
                    "imported_at": row[3],
                    "top_n": row[4],
                }
        except sqlite3.Error:
            loaded = {}
        finally:
            connection.close()
    folder = import_dir()
    files = (
        sorted(p.name for p in folder.iterdir() if p.is_file() and _NAME.match(p.name))
        if folder.is_dir()
        else []
    )
    lists = []
    for spec in LISTS.values():
        info = loaded.get(spec.id)
        lists.append(
            {
                "id": spec.id,
                "label": spec.label,
                "kinds": list(spec.kinds),
                "note": spec.note,
                "loaded": info is not None,
                "entries": info["entries"] if info else 0,
                "source": info["source"] if info else None,
                "imported_at": info["imported_at"] if info else None,
                "top_n": info["top_n"] if info else None,
                "importing": spec.id in _running,
                "last_error": _last_error.get(spec.id),
            }
        )
    return {"lists": lists, "import_files": files}


def resolve_import_file(name: str) -> Path:
    """A file in the import folder, by bare name. Anything that is not a plain name is refused."""
    if not _NAME.match(name):
        raise ValueError(
            "the file name may only contain letters, digits, dots, dashes and underscores"
        )
    folder = import_dir().resolve()
    path = (folder / name).resolve()
    if path.parent != folder or not path.is_file():
        raise FileNotFoundError(name)
    return path


def _lines(source: Path) -> tuple[str, Any]:
    """Text lines of the file, or of the first CSV/TXT member of a zip archive."""
    if source.suffix.lower() == ".zip":
        archive = zipfile.ZipFile(source)
        member = next(
            (
                info
                for info in archive.infolist()
                if not info.is_dir() and info.filename.lower().endswith((".csv", ".txt"))
            ),
            None,
        )
        if member is None:
            archive.close()
            raise ValueError("the archive holds no .csv or .txt file")
        handle = io.TextIOWrapper(archive.open(member), encoding="utf-8", errors="replace")
        return source.name + "!" + member.filename, _Closing(handle, archive)
    handle = source.open("r", encoding="utf-8", errors="replace", newline="")
    return source.name, handle


class _Closing:
    def __init__(self, *handles: Any) -> None:
        self._handles = handles

    def __iter__(self) -> Any:
        return iter(self._handles[0])

    def close(self) -> None:
        for handle in self._handles:
            handle.close()


def _tranco_values(lines: Any, top_n: int) -> Iterator[str]:
    for row in csv.reader(lines):
        if len(row) < 2:
            continue
        try:
            rank = int(row[0])
        except ValueError:
            continue  # a header row or a malformed line
        if rank > top_n:
            continue
        host = row[1].strip().strip('"').lower().rstrip(".")
        if len(host) <= 253 and _HOST.match(host):
            yield host


def _nsrl_values(lines: Any) -> Iterator[str]:
    for row in csv.reader(lines):
        for field in row:
            digest = field.strip().strip('"').lower()
            if _DIGEST.match(digest):
                yield digest


def import_file(list_id: str, source: Path, top_n: int | None = None) -> dict[str, Any]:
    """Replace one list with the entries of `source`. Blocking; call it from a thread.

    The whole replacement is one transaction, so a failed import leaves the previous
    list in place. Returns what was stored.
    """
    spec = spec_for(list_id)
    if spec is None:
        raise ValueError(f"unknown list '{list_id}'")
    if list_id == "tranco":
        limit = top_n if top_n is not None else 10_000
        if not 1 <= limit <= MAX_TOP_N:
            raise ValueError(f"top_n must be between 1 and {MAX_TOP_N}")
    else:
        limit = None

    with _lock:
        label, lines = _lines(source)
        base_dir().mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(db_path(), timeout=60, isolation_level=None)
        try:
            connection.executescript(_SCHEMA)
            values = _tranco_values(lines, limit) if list_id == "tranco" else _nsrl_values(lines)
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute("DELETE FROM entries WHERE list = ?", (list_id,))
                # Duplicates are dropped by the primary key (INSERT OR IGNORE).
                batch: list[tuple[str, str]] = []
                for value in values:
                    batch.append((list_id, value))
                    if len(batch) >= BATCH:
                        connection.executemany(
                            "INSERT OR IGNORE INTO entries (list, value) VALUES (?, ?)", batch
                        )
                        batch.clear()
                if batch:
                    connection.executemany(
                        "INSERT OR IGNORE INTO entries (list, value) VALUES (?, ?)", batch
                    )
                total = connection.execute(
                    "SELECT COUNT(*) FROM entries WHERE list = ?", (list_id,)
                ).fetchone()[0]
                connection.execute(
                    "INSERT OR REPLACE INTO meta (list, source, entries, imported_at, top_n) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        list_id,
                        label,
                        total,
                        datetime.now(UTC).isoformat(timespec="seconds"),
                        limit,
                    ),
                )
                connection.execute("COMMIT")
            except BaseException:
                connection.execute("ROLLBACK")
                raise
        finally:
            connection.close()
            if hasattr(lines, "close"):
                lines.close()
    return {"list": list_id, "entries": total, "source": label, "top_n": limit}


def clear(list_id: str) -> None:
    if spec_for(list_id) is None:
        raise ValueError(f"unknown list '{list_id}'")
    with _lock:
        if not db_path().is_file():
            return
        connection = sqlite3.connect(db_path(), timeout=60, isolation_level=None)
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DELETE FROM entries WHERE list = ?", (list_id,))
            connection.execute("DELETE FROM meta WHERE list = ?", (list_id,))
            connection.execute("COMMIT")
        finally:
            connection.close()
