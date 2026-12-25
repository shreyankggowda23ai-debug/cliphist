"""Parsing, normalization and ingestion of clipboard snapshots.

Supported inputs (all local files, obviously):

* ``.txt`` / ``.md`` -- entries are blocks separated by a blank line or by a
  line containing only ``---`` / ``===``.  A block may span several lines.
* ``.jsonl`` -- one JSON value per line (a string, or an object with a
  ``content``/``text``/``clipboard``/``value`` string field).
* ``.json`` -- a list of strings/objects, a single string/object, or an
  object wrapping a list under ``entries``/``history``/``items`` (this is
  also the shape produced by ``cliphist export --format json``).
* directories -- every supported file under the directory, recursively,
  in sorted order.
* SQLite cliphist DBs -- for diff/summarize inputs (not ingest sources).

Normalization: CRLF/CR become LF, trailing whitespace is trimmed from
every line, and leading/trailing blank lines of an entry are removed.
Entries that normalize to empty are skipped.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .db import connect, default_db_path, hash_content, insert_entry, now_iso, read_db_snapshot

SUPPORTED_SUFFIXES = {".txt", ".md", ".json", ".jsonl"}
DB_SUFFIXES = {".db", ".sqlite", ".sqlite3"}
_CONTENT_KEYS = ("content", "text", "clipboard", "value", "entry", "clip")
_CONTAINER_KEYS = ("entries", "history", "items", "snapshots", "clipboard_history")


@dataclass
class ParseResult:
    entries: list[str] = field(default_factory=list)
    skipped: int = 0
    warnings: list[str] = field(default_factory=list)


def normalize_text(text: str) -> str:
    """CRLF/CR -> LF, trim trailing whitespace per line, strip entry ends."""
    if not isinstance(text, str):
        text = str(text)
    unified = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in unified.split("\n")]
    # Drop leading/trailing blank lines of the entry as a whole.
    while lines and lines[0] == "":
        lines.pop(0)
    while lines and lines[-1] == "":
        lines.pop()
    return "\n".join(lines)


def _entry_from_item(item: object) -> str | None:
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        for key in _CONTENT_KEYS:
            value = item.get(key)
            if isinstance(value, str):
                return value
    return None


def _entries_from_json_data(data: object, label: str, result: ParseResult) -> None:
    if isinstance(data, list):
        for item in data:
            text = _entry_from_item(item)
            if text is None:
                result.skipped += 1
                result.warnings.append(f"{label}: JSON item without text content skipped")
            else:
                result.entries.append(text)
        return
    if isinstance(data, dict):
        for key in _CONTAINER_KEYS:
            if isinstance(data.get(key), list):
                _entries_from_json_data(data[key], label, result)
                return
        text = _entry_from_item(data)
        if text is not None:
            result.entries.append(text)
            return
        result.skipped += 1
        result.warnings.append(f"{label}: JSON object has no text entries; skipped")
        return
    if isinstance(data, str):
        result.entries.append(data)
        return
    result.skipped += 1
    result.warnings.append(f"{label}: unsupported JSON value skipped")


def _split_text_blocks(text: str) -> list[str]:
    unified = text.replace("\r\n", "\n").replace("\r", "\n")
    blocks: list[str] = []
    current: list[str] = []

    def flush() -> None:
        if current:
            block = normalize_text("\n".join(current))
            if block:
                blocks.append(block)
            current.clear()

    for line in unified.split("\n"):
        stripped = line.strip()
        if stripped == "" or stripped in ("---", "==="):
            flush()
        else:
            current.append(line.rstrip())
    flush()
    return blocks


def parse_text(text: str, suffix: str = ".txt", label: str = "<stdin>") -> ParseResult:
    """Parse snapshot text according to its (claimed) format."""
    result = ParseResult()
    suffix = suffix.lower()
    if suffix == ".jsonl":
        unified = text.replace("\r\n", "\n").replace("\r", "\n")
        for lineno, line in enumerate(unified.split("\n"), start=1):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
            except (json.JSONDecodeError, ValueError) as exc:
                result.skipped += 1
                result.warnings.append(f"{label}:{lineno}: malformed JSONL line skipped ({exc})")
                continue
            before = result.skipped
            _entries_from_json_data(data, f"{label}:{lineno}", result)
            if result.skipped > before and isinstance(data, (dict, list)):
                # _entries_from_json_data already warned with label.
                pass
    elif suffix == ".json":
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError) as exc:
            result.skipped += 1
            result.warnings.append(f"{label}: malformed JSON skipped ({exc})")
            return result
        _entries_from_json_data(data, label, result)
    else:  # .txt, .md and stdin default
        result.entries.extend(_split_text_blocks(text))
    return result


def _read_file_text(path: Path) -> str:
    raw = path.read_bytes()
    return raw.decode("utf-8-sig", errors="replace")


def parse_file(path: str | Path) -> ParseResult:
    """Parse one supported snapshot file."""
    p = Path(path).expanduser()
    if p.is_dir():
        raise IsADirectoryError(f"expected a file, got directory: {p}")
    if not p.is_file():
        raise FileNotFoundError(f"file not found: {p}")
    return parse_text(_read_file_text(p), suffix=p.suffix, label=str(p))


def iter_supported_files(directory: str | Path) -> list[Path]:
    root = Path(directory).expanduser()
    files = [p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in SUPPORTED_SUFFIXES]
    return sorted(files, key=lambda p: str(p).lower())


def is_db_file(path: str | Path) -> bool:
    p = Path(path).expanduser()
    if p.suffix.lower() in DB_SUFFIXES:
        return p.is_file()
    if p.is_file():
        try:
            with p.open("rb") as fh:
                return fh.read(16) == b"SQLite format 3\x00"
        except OSError:
            return False
    return False


def _merge_parse(results: Iterable[ParseResult]) -> ParseResult:
    merged = ParseResult()
    for r in results:
        merged.entries.extend(r.entries)
        merged.skipped += r.skipped
        merged.warnings.extend(r.warnings)
    return merged


def entries_from_source(source: object) -> list[str]:
    """Resolve any snapshot source to a list of normalized entries.

    Accepts a path to a .txt/.md/.json/.jsonl file or directory, a path to
    a cliphist SQLite DB, an iterable of strings, an iterable of row dicts
    with a ``content`` field, or a ``{hash: content}`` mapping.
    """
    if isinstance(source, dict):
        raw = [v for v in source.values() if isinstance(v, str)]
        return [e for e in (normalize_text(x) for x in raw) if e]
    if isinstance(source, (str, Path)):
        p = Path(source).expanduser()
        if not p.exists():
            raise FileNotFoundError(f"path not found: {p}")
        if is_db_file(p):
            snapshot = read_db_snapshot(p)
            return [snapshot[h] for h in sorted(snapshot, key=lambda h: snapshot[h])]
        if p.is_dir():
            parsed = _merge_parse(parse_file(f) for f in iter_supported_files(p))
            return [e for e in (normalize_text(x) for x in parsed.entries) if e]
        parsed = parse_file(p)
        return [e for e in (normalize_text(x) for x in parsed.entries) if e]
    if isinstance(source, Iterable):
        out: list[str] = []
        for item in source:  # type: ignore[union-attr]
            text = _entry_from_item(item)
            if text is not None:
                normalized = normalize_text(text)
                if normalized:
                    out.append(normalized)
        return out
    raise TypeError(f"unsupported snapshot source type: {type(source).__name__}")


def snapshot_from_source(source: object) -> dict[str, str]:
    """Resolve any snapshot source to a deduplicated ``{hash: content}`` map."""
    entries = entries_from_source(source)
    snapshot: dict[str, str] = {}
    for entry in entries:
        snapshot[hash_content(entry)] = entry
    return snapshot


def ingest_entries(
    raw_entries: Iterable[str],
    db_path: str | Path | None = None,
    *,
    skipped: int = 0,
    warnings: list[str] | None = None,
) -> dict:
    """Normalize and store entries, returning an ingest report dict."""
    db = Path(db_path).expanduser() if db_path else default_db_path()
    report: dict = {
        "added": 0,
        "duplicates": 0,
        "skipped": int(skipped),
        "total": 0,
        "warnings": list(warnings or []),
        "db_path": str(db),
    }
    conn = connect(db)
    try:
        ts = now_iso()
        with conn:
            for raw in raw_entries:
                content = normalize_text(raw)
                if not content:
                    report["skipped"] += 1
                    continue
                report["total"] += 1
                if insert_entry(conn, content, when=ts):
                    report["added"] += 1
                else:
                    report["duplicates"] += 1
    finally:
        conn.close()
    return report


def ingest_file(
    source: str | Path | None = None,
    db_path: str | Path | None = None,
    *,
    stdin_text: str | None = None,
) -> dict:
    """Ingest a clipboard dump file/directory (or stdin text) into the DB.

    Returns ``{"added", "duplicates", "skipped", "total", "warnings",
    "db_path"}``.  Malformed JSONL lines are skipped with a warning rather
    than aborting the whole ingest.
    """
    if stdin_text is not None:
        parsed = parse_text(stdin_text, suffix=".txt", label="<stdin>")
        return ingest_entries(parsed.entries, db_path, skipped=parsed.skipped, warnings=parsed.warnings)

    if source is None or str(source) == "-":
        text = sys.stdin.read()
        parsed = parse_text(text, suffix=".txt", label="<stdin>")
        return ingest_entries(parsed.entries, db_path, skipped=parsed.skipped, warnings=parsed.warnings)

    p = Path(source).expanduser()
    if not p.exists():
        raise FileNotFoundError(f"path not found: {p}")
    if p.is_dir():
        files = iter_supported_files(p)
        parsed = _merge_parse(parse_file(f) for f in files)
        if not files:
            parsed.warnings.append(f"{p}: no .txt/.md/.json/.jsonl files found")
        return ingest_entries(parsed.entries, db_path, skipped=parsed.skipped, warnings=parsed.warnings)
    if p.suffix.lower() not in SUPPORTED_SUFFIXES:
        raise ValueError(
            f"unsupported file type '{p.suffix or '(none)'}': {p} "
            f"(supported: .txt, .md, .json, .jsonl)"
        )
    parsed = parse_file(p)
    return ingest_entries(parsed.entries, db_path, skipped=parsed.skipped, warnings=parsed.warnings)
