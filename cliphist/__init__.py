"""Cliphist: a local clipboard-history differ/auditor (stdlib only).

Library API:
    ingest_file(source, db_path=None, *, stdin_text=None) -> report dict
    diff_snapshots(a, b, *, limit=None, redact=False)     -> diff dict
    summarize(source=None, db_path=None, *, last=None)    -> summary dict
    classify(entry)                                       -> {kind, domains, flags, ...}
"""

from .diff import diff_snapshots
from .heuristics import classify, redact_entry
from .ingest import ingest_file, normalize_text
from .summarize import summarize

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "classify",
    "diff_snapshots",
    "ingest_file",
    "normalize_text",
    "redact_entry",
    "summarize",
]
