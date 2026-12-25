# Security notes

Cliphist audits **your own saved clipboard dumps** locally. It makes
no network calls; the history DB (SQLite) lives wherever you put it.

Scanner notes: this repo's heuristics module intentionally contains a
credential-assignment *detection regex* (key=value shapes) and the
README describes it — scanners may flag the pattern text itself. It
is detection logic, not a leaked credential. All fixtures contain
fake sample data only.

Use `--redact` on export/diff output when sharing results.
