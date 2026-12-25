"""Snapshot diffing by content hash (set semantics, no network, no fuzzy match).

"Changed" entries cannot be detected by identity -- a snapshot entry has
no stable ID -- so the meaningful buckets are: *added* (only in B),
*removed* (only in A) and *common* (present, unchanged, in both).
"""

from __future__ import annotations

from .heuristics import redact_entry
from .ingest import snapshot_from_source


def diff_snapshots(a, b, *, limit: int | None = None, redact: bool = False) -> dict:
    """Diff two snapshots given as paths, DBs, mappings or entry iterables.

    Returns ``{"added", "removed", "common", "added_count",
    "removed_count", "common_count", "total_a", "total_b", "limit",
    "truncated"}``.  Lists are sorted by content for a stable, readable
    unified-style listing.  ``limit`` caps how many items appear in each
    list (counts always reflect the full diff).  With ``redact=True``,
    suspicious entries are masked in the returned lists.
    """
    snap_a = snapshot_from_source(a)
    snap_b = snapshot_from_source(b)

    def _sorted_contents(snapshot: dict[str, str], hashes) -> list[str]:
        return sorted((snapshot[h] for h in hashes), key=lambda c: c.lower())

    hash_a, hash_b = set(snap_a), set(snap_b)
    added = _sorted_contents(snap_b, hash_b - hash_a)
    removed = _sorted_contents(snap_a, hash_a - hash_b)
    common = _sorted_contents(snap_a, hash_a & hash_b)

    def _apply(values: list[str]) -> list[str]:
        display = [redact_entry(v) if redact else v for v in values]
        return display[:limit] if limit is not None else display

    truncated = False
    if limit is not None:
        truncated = len(added) > limit or len(removed) > limit or len(common) > limit

    return {
        "added": _apply(added),
        "removed": _apply(removed),
        "common": _apply(common),
        "added_count": len(added),
        "removed_count": len(removed),
        "common_count": len(common),
        "total_a": len(snap_a),
        "total_b": len(snap_b),
        "limit": limit,
        "truncated": truncated,
    }
