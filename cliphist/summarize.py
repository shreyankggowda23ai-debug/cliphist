"""Summaries over a history DB or any snapshot source."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Iterable

from .db import default_db_path, fetch_all
from .heuristics import classify, is_suspicious
from .ingest import entries_from_source, is_db_file

_KINDS = ("url", "email", "long-token", "plain")


def _resolve_entries(
    source: object | None,
    db_path: str | Path | None,
    last: int | None,
) -> list[str]:
    # Explicit DB (CLI --db) wins when no positional source is given.
    target: object | None = source
    if target is None:
        target = Path(db_path).expanduser() if db_path else default_db_path()
        if not Path(target).is_file():
            raise FileNotFoundError(
                f"no cliphist database at {target}; run 'cliphist ingest ...' first "
                "or pass --db PATH"
            )
    if isinstance(target, (str, Path)) and is_db_file(target):
        rows = fetch_all(target, last=last)
        return [r["content"] for r in rows]
    entries = entries_from_source(target)
    if last is not None:
        if last <= 0:
            return []
        entries = entries[-last:]
    return entries


def summarize(
    source: object | None = None,
    db_path: str | Path | None = None,
    *,
    last: int | None = None,
) -> dict:
    """Summarize a DB / snapshot / iterable of entries.

    ``source`` may be a cliphist DB path, a snapshot file or directory, a
    ``{hash: content}`` mapping, or an iterable of entries/rows.  When
    ``source`` is None, ``db_path`` (or the default DB location) is used.

    Returns a dict with ``total``, ``by_kind``, ``top_domains``, ``size``
    (chars/bytes statistics), ``flagged`` (possible-secret/control-char
    count) and per-kind breakdowns.
    """
    entries = _resolve_entries(source, db_path, last)
    by_kind: Counter[str] = Counter({k: 0 for k in _KINDS})
    domain_counts: Counter[str] = Counter()
    flagged = 0
    for entry in entries:
        info = classify(entry)
        by_kind[info["kind"]] += 1
        domain_counts.update(info["domains"])
        if is_suspicious(info):
            flagged += 1

    total = len(entries)
    char_counts = [len(e) for e in entries]
    byte_counts = [len(e.encode("utf-8", "replace")) for e in entries]
    top_domains = [
        {"domain": domain, "count": count}
        for domain, count in sorted(domain_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return {
        "total": total,
        "by_kind": dict(by_kind),
        "top_domains": top_domains,
        "flagged": flagged,
        "size": {
            "total_chars": sum(char_counts),
            "avg_chars": round(sum(char_counts) / total, 2) if total else 0.0,
            "min_chars": min(char_counts) if char_counts else 0,
            "max_chars": max(char_counts) if char_counts else 0,
            "total_bytes": sum(byte_counts),
            "avg_bytes": round(sum(byte_counts) / total, 2) if total else 0.0,
        },
    }
