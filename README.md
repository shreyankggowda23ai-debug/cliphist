# Cliphist

A local clipboard-history **differ / auditor**. Ingest clipboard snapshots
you saved yourself (text exports, JSON, JSONL, Markdown dumps), dedupe them
into a local SQLite history, diff two snapshots to see what changed, and
summarize what kind of stuff you actually copy — flagging URLs, emails,
long secret-looking tokens and control characters along the way.

**100% local. Pure Python standard library. No network, no telemetry, no
accounts.** Nothing you ingest is ever sent anywhere; there isn't even any
network code in the project.

## Why

Clipboard managers and ad-hoc "save my clipboard" exports pile up a messy,
duplicated record of everything you copied — including, sometimes, things
you *really* shouldn't have copied (tokens, passwords, one-time codes).
Cliphist helps you answer, offline and privately:

- What did I copy between snapshot A and snapshot B?
- How much of this history is duplicated?
- Are there long secret-looking strings hiding in here that I should rotate?
- What do I mostly copy — links? emails? plain text?

## Quickstart

No dependencies beyond Python 3.9+. From a checkout:

```bash
python -m cliphist demo
python -m cliphist ingest ./snapshots/2026-01-01.txt
python -m cliphist summarize
python -m cliphist diff ./snapshots/2026-01-01.txt ./snapshots/2026-01-02.txt
python -m cliphist export --format json --out history-export.json
```

Or install it (still stdlib at runtime):

```bash
pip install .
cliphist demo
```

`demo` builds two tiny in-memory-style temp snapshots (fake data only),
ingests both, diffs them and summarizes — a safe end-to-end smoke test.

## Commands

### `ingest <file-or-dir> [--db PATH] [--stdin]`

Read `.txt` / `.md` / `.json` / `.jsonl` clipboard dumps (a directory is
walked recursively), normalize them (CRLF → LF, trailing whitespace
trimmed per line), hash each entry with SHA-256 and append new entries to
the local SQLite history. Reports `Added` / `Duplicates` / `Skipped`.

- `.txt` / `.md`: entries are blocks separated by a blank line or a line
  containing only `---` / `===` (a block may span multiple lines).
- `.jsonl`: one JSON value per line — a string, or an object with a
  `content` / `text` / `clipboard` / `value` string field. Malformed lines
  are skipped with a warning; the rest of the file still ingests.
- `.json`: a list of strings/objects, a single string/object, or an object
  wrapping a list under `entries` / `history` / `items` (the shape
  `export --format json` produces).
- `--stdin`: read the snapshot from standard input instead of a file.

### `diff <A> <B> [--limit N] [--redact]`

Diff two snapshots. Each side may be a snapshot file/directory, a cliphist
SQLite DB, or a JSON export — compare two raw dumps directly, two DBs, or
a dump against an export.

Output: entry counts for A and B, then `Added (in B only)`, `Removed (in A
only)` and `Common (unchanged)` counts with a unified-style listing
(`-`/removed, `+`/added). Entries have no stable identity, so "changed"
shows up as one removal plus one addition; `Common` is the unchanged set.
`--limit N` caps the listing per section (counts stay exact). `--redact`
masks flagged entries (see below).

### `summarize [--db PATH] [--last N]`

Counts by kind (`url` / `email` / `long-token` / `plain`), top URL domains,
size statistics (chars/bytes, min/avg/max), and how many entries the
heuristics flagged. `--last N` restricts to the most recent N entries. A
snapshot file/DB path may also be given positionally.

### `export [--db PATH] [--format json|md] [--out FILE] [--last N] [--redact]`

Export the history as JSON (default) or Markdown. Export is local-only:
output goes to stdout or the `--out` file. If any entries are flagged
(possible secrets / control chars), a warning is printed to stderr; use
`--redact` to mask those entries (`[REDACTED len=… sha256:…]`) instead.

### `demo`

End-to-end demo on two tiny temporary snapshots with fake data only.
Creates a temp DB, ingests both snapshots, diffs them and summarizes,
then deletes everything.

## Library API

```python
from cliphist import classify, diff_snapshots, ingest_file, summarize

report = ingest_file("snapshot.jsonl", db_path="history.db")
# {'added': 2, 'duplicates': 1, 'skipped': 0, 'total': 3, ...}

d = diff_snapshots("a.txt", "b.json", redact=True)
# {'added': [...], 'removed': [...], 'common': [...],
#  'added_count': ..., 'removed_count': ..., 'common_count': ...}

s = summarize(db_path="history.db", last=100)
# {'total': ..., 'by_kind': {...}, 'top_domains': [...], 'size': {...}}

info = classify("see https://example.com/docs")
# {'kind': 'url', 'domains': ['example.com'], 'flags': ['url'], ...}
```

## Privacy model

- **100% local.** Cliphist has no network code: no sockets, no HTTP, no
  analytics. Files are read from paths you pass (or stdin) and results are
  written to a local SQLite DB / export file you choose.
- **DB location.** Default: `~/.cliphist/cliphist.db` (override with
  `--db PATH` or the `CLIPHIST_DB` environment variable). The DB is a
  plain SQLite file holding exactly what you ingested, `first_seen` /
  `last_seen` timestamps and a `times_seen` counter.
- **Exports** stay on your machine but can contain everything you ever
  copied — treat export files like the secrets they may accidentally
  contain. `--redact` masks heuristic-flagged entries in both `diff` and
  `export` output.
- Deleting the DB file deletes the history. `demo` uses a temp dir and
  leaves nothing.

## Heuristics & limitations

`classify()` is a deliberate, small heuristic — documented as such:

- **Kinds:** `url` (contains an `http(s)://` or `www.` URL), else `email`,
  else `long-token` (a 20+ character contiguous token that looks
  secret-ish, or a `password=`/`api_key=`-style assignment), else `plain`.
  Flags (`url`, `email`, `possible-secret`, `control-chars`) can co-occur;
  kind precedence is url > email > long-token > plain.
- **"possible-secret" is only a hint.** It uses word boundaries (a long
  ordinary sentence is *not* flagged), a ≥20-char token with digit/letter
  mix or mixed case, length ≥32 alone, or a credential assignment. It will
  both miss real secrets (short ones, split ones, unusual encodings) and
  flag harmless long tokens (build hashes, long IDs). Never treat it as a
  verdict — rotate anything real that it finds.
- **Text splitting is a convention.** `.txt`/`.md` dumps are split on blank
  lines / `---` separators. A single clipboard item containing a blank
  line will be seen as two entries; prefer JSON/JSONL for exact entries.
- **Diffing is set-based** by SHA-256 of normalized content: no fuzzy
  matching, no "edited entry" detection beyond removed+added.
- Binary clipboard content (images, files) is out of scope — text only.

## Tests

```bash
python -m unittest discover -s tests -v
```

Stdlib `unittest` + `tempfile` only; fixtures under `tests/fixtures/` are
tiny and contain fake data only (e.g. `FAKEDEMOSECRET…`).

## Layout

```
cliphist/
  __init__.py     library API (ingest_file, diff_snapshots, summarize, classify)
  __main__.py     python -m cliphist
  cli.py          argparse CLI (ingest / diff / summarize / export / demo)
  db.py           SQLite store (hash PK, first/last_seen, times_seen, user_version)
  ingest.py       parsing + normalization of .txt/.md/.json/.jsonl/stdin/DBs
  diff.py         hash-set snapshot diffing with --limit/--redact support
  heuristics.py   classify(): url/email/possible-secret/control-chars
  summarize.py    counts by kind, top domains, size stats
tests/
  fixtures/       tiny fake snapshots
  test_classify.py / test_ingest.py / test_diff.py / test_cli.py
pyproject.toml    setuptools packaging (console script: cliphist)
```

## License

MIT — see `LICENSE`.
