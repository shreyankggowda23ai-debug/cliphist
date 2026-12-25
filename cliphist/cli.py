"""Command-line interface: ``python -m cliphist ...`` / ``cliphist ...``."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

from . import __version__
from .db import default_db_path, fetch_all, now_iso
from .diff import diff_snapshots
from .heuristics import classify, is_suspicious, redact_entry
from .ingest import ingest_file
from .summarize import summarize

__all__ = ["main", "cli_entry"]


def _db_arg(value: str | None) -> Path:
    return Path(value).expanduser() if value else default_db_path()


def _print_prefixed(prefix: str, text: str) -> None:
    for line in text.split("\n"):
        print(f"{prefix} {line}" if line else prefix)


def _cmd_ingest(args: argparse.Namespace) -> int:
    if args.stdin:
        if args.source not in (None, "-"):
            print("Error: pass a source OR --stdin, not both", file=sys.stderr)
            return 2
        stdin_text = sys.stdin.read()
        report = ingest_file(db_path=_db_arg(args.db), stdin_text=stdin_text)
        label = "<stdin>"
    else:
        if not args.source:
            print("Error: ingest needs a file/directory path (or --stdin)", file=sys.stderr)
            return 2
        report = ingest_file(args.source, db_path=_db_arg(args.db))
        label = args.source
    for warning in report["warnings"]:
        print(f"Warning: {warning}", file=sys.stderr)
    print(f"Ingested from {label}")
    print(f"  Added: {report['added']}")
    print(f"  Duplicates: {report['duplicates']}")
    print(f"  Skipped: {report['skipped']}")
    print(f"  Total processed: {report['total']}")
    print(f"  Database: {report['db_path']}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    if args.limit is not None and args.limit < 0:
        print("Error: --limit must be >= 0", file=sys.stderr)
        return 2
    result = diff_snapshots(args.a, args.b, limit=args.limit, redact=args.redact)
    print(f"Snapshot A entries: {result['total_a']}")
    print(f"Snapshot B entries: {result['total_b']}")
    print(f"Added (in B only): {result['added_count']}")
    print(f"Removed (in A only): {result['removed_count']}")
    print(f"Common (unchanged): {result['common_count']}")
    print()
    print("--- Removed (in A only)")
    for entry in result["removed"]:
        _print_prefixed("-", entry)
    if not result["removed"]:
        print("  (none)")
    print("+++ Added (in B only)")
    for entry in result["added"]:
        _print_prefixed("+", entry)
    if not result["added"]:
        print("  (none)")
    if result["truncated"]:
        print(f"... listing truncated at --limit {args.limit} per section")
    return 0


def _cmd_summarize(args: argparse.Namespace) -> int:
    if args.last is not None and args.last < 0:
        print("Error: --last must be >= 0", file=sys.stderr)
        return 2
    source = args.source
    summary = summarize(source=source, db_path=_db_arg(args.db) if args.db or not source else None, last=args.last)
    heading = f"Total entries: {summary['total']}"
    if args.last is not None:
        heading += f" (last {args.last})"
    print(heading)
    print("By kind:")
    for kind in ("url", "email", "long-token", "plain"):
        print(f"  {kind}: {summary['by_kind'].get(kind, 0)}")
    print("Top domains:")
    if summary["top_domains"]:
        for item in summary["top_domains"]:
            print(f"  {item['domain']}: {item['count']}")
    else:
        print("  (none)")
    size = summary["size"]
    print("Size:")
    print(f"  Total chars: {size['total_chars']}")
    print(f"  Average chars: {size['avg_chars']}")
    print(f"  Min chars: {size['min_chars']}")
    print(f"  Max chars: {size['max_chars']}")
    print(f"  Total bytes (UTF-8): {size['total_bytes']}")
    print(f"Flagged entries (possible-secret/control-chars): {summary['flagged']}")
    return 0


def _render_markdown(rows: list[dict], redact: bool, flagged: int) -> str:
    lines = [
        "# Cliphist export",
        "",
        f"Exported at: {now_iso()}",
        f"Count: {len(rows)}",
        "",
    ]
    if flagged and not redact:
        lines += [
            "> **Warning:** this export contains entries flagged by the "
            "possible-secret/control-chars heuristics. Keep it local.",
            "",
        ]
    for idx, row in enumerate(rows, start=1):
        info = classify(row["content"])
        content = redact_entry(row["content"], info) if redact else row["content"]
        longest_run = 0
        run = 0
        for ch in content:
            run = run + 1 if ch == "`" else 0
            longest_run = max(longest_run, run)
        fence = "`" * max(3, longest_run + 1)
        lines += [
            f"## {idx}. {info['kind']}",
            "",
            f"- hash: `{row['hash']}`",
            f"- first_seen: {row['first_seen']}",
            f"- last_seen: {row['last_seen']}",
            f"- times_seen: {row['times_seen']}",
            f"- flags: {', '.join(info['flags']) if info['flags'] else '(none)'}",
            "",
            fence,
            content,
            fence,
            "",
        ]
    return "\n".join(lines)


def _cmd_export(args: argparse.Namespace) -> int:
    if args.last is not None and args.last < 0:
        print("Error: --last must be >= 0", file=sys.stderr)
        return 2
    db_path = _db_arg(args.db)
    if not db_path.is_file():
        print(
            f"Error: no cliphist database at {db_path}; run 'cliphist ingest ...' first "
            "or pass --db PATH",
            file=sys.stderr,
        )
        return 2
    rows = fetch_all(db_path, last=args.last)
    flagged_rows = [r for r in rows if is_suspicious(classify(r["content"]))]
    if flagged_rows and not args.redact:
        print(
            f"Warning: export contains {len(flagged_rows)} flagged entr"
            f"{'y' if len(flagged_rows) == 1 else 'ies'} (possible-secret/control-chars); "
            "the export stays on this machine -- keep it that way, or re-run with --redact.",
            file=sys.stderr,
        )
    elif flagged_rows and args.redact:
        print(f"Note: {len(flagged_rows)} flagged entries redacted in export.", file=sys.stderr)

    if args.format == "json":
        entries = []
        for row in rows:
            info = classify(row["content"])
            entries.append(
                {
                    "hash": row["hash"],
                    "content": redact_entry(row["content"], info) if args.redact else row["content"],
                    "first_seen": row["first_seen"],
                    "last_seen": row["last_seen"],
                    "times_seen": row["times_seen"],
                    "kind": info["kind"],
                    "domains": info["domains"],
                    "flags": info["flags"],
                    "redacted": bool(args.redact and is_suspicious(info)),
                }
            )
        payload = {
            "tool": "cliphist",
            "version": 1,
            "exported_at": now_iso(),
            "count": len(entries),
            "entries": entries,
        }
        output = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    else:
        output = _render_markdown(rows, redact=args.redact, flagged=len(flagged_rows))

    if args.out:
        out_path = Path(args.out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output, encoding="utf-8", newline="\n")
        print(f"Exported {len(rows)} entries to {out_path}", file=sys.stderr)
    else:
        sys.stdout.write(output)
    return 0


def _cmd_demo(_args: argparse.Namespace) -> int:
    print("Cliphist demo (temporary snapshots, fake data only, nothing leaves this machine)")
    print()
    snapshot_a = (
        "https://example.com/docs/getting-started\n"
        "\n"
        "alice@example.com\n"
        "\n"
        "Release notes draft v1 (fake)\n"
        "\n"
        "FAKEDEMOSECRET0123456789abcdef\n"
    )
    snapshot_b = (
        "https://example.com/docs/getting-started\n"
        "\n"
        "https://example.org/news/release-1\n"
        "\n"
        "Release notes draft v1 (fake)\n"
        "\n"
        "Deploy checklist for staging (fake)\n"
    )
    with tempfile.TemporaryDirectory(prefix="cliphist-demo-") as tmp:
        root = Path(tmp)
        file_a, file_b = root / "snapshot-a.txt", root / "snapshot-b.txt"
        db_path = root / "demo.db"
        file_a.write_text(snapshot_a, encoding="utf-8", newline="\n")
        file_b.write_text(snapshot_b, encoding="utf-8", newline="\n")

        print("== Ingest snapshot A ==")
        report_a = ingest_file(file_a, db_path=db_path)
        print(f"  Added: {report_a['added']}  Duplicates: {report_a['duplicates']}  Skipped: {report_a['skipped']}")
        print("== Ingest snapshot B ==")
        report_b = ingest_file(file_b, db_path=db_path)
        print(f"  Added: {report_b['added']}  Duplicates: {report_b['duplicates']}  Skipped: {report_b['skipped']}")
        print()
        print("== Diff snapshot A -> B ==")
        result = diff_snapshots(file_a, file_b)
        print(f"  Added (in B only): {result['added_count']}")
        print(f"  Removed (in A only): {result['removed_count']}")
        print(f"  Common (unchanged): {result['common_count']}")
        for entry in result["removed"]:
            _print_prefixed("-", entry)
        for entry in result["added"]:
            _print_prefixed("+", entry)
        print()
        print("== Summarize history DB ==")
        summary = summarize(db_path=db_path)
        print(f"  Total entries: {summary['total']}")
        for kind in ("url", "email", "long-token", "plain"):
            print(f"  {kind}: {summary['by_kind'].get(kind, 0)}")
        print(f"  Top domains: {', '.join(d['domain'] for d in summary['top_domains']) or '(none)'}")
        print(f"  Flagged entries (possible-secret/control-chars): {summary['flagged']}")
        info = classify("FAKEDEMOSECRET0123456789abcdef")
        print(f"  Heuristic example: the fake demo token classifies as kind={info['kind']} flags={info['flags']}")
    print()
    print("Demo done. Nothing was sent anywhere.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cliphist",
        description="Local clipboard-history differ/auditor (100% local, stdlib only).",
    )
    parser.add_argument("--version", action="version", version=f"cliphist {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ingest = sub.add_parser("ingest", help="ingest a .txt/.md/.json/.jsonl file or directory into the history DB")
    p_ingest.add_argument("source", nargs="?", help="file or directory (or '-' with --stdin)")
    p_ingest.add_argument("--db", help="history DB path (default: ~/.cliphist/cliphist.db)")
    p_ingest.add_argument("--stdin", action="store_true", help="read the snapshot from stdin")
    p_ingest.set_defaults(func=_cmd_ingest)

    p_diff = sub.add_parser("diff", help="diff two snapshots (files, dirs, DBs or JSON exports)")
    p_diff.add_argument("a", help="snapshot A (before)")
    p_diff.add_argument("b", help="snapshot B (after)")
    p_diff.add_argument("--limit", type=int, default=None, help="max entries listed per section")
    p_diff.add_argument("--redact", action="store_true", help="mask flagged (secret/control-char) entries in output")
    p_diff.set_defaults(func=_cmd_diff)

    p_sum = sub.add_parser("summarize", help="summarize the history DB (or a snapshot file)")
    p_sum.add_argument("source", nargs="?", help="optional snapshot/DB path instead of --db")
    p_sum.add_argument("--db", help="history DB path (default: ~/.cliphist/cliphist.db)")
    p_sum.add_argument("--last", type=int, default=None, help="only consider the most recent N entries")
    p_sum.set_defaults(func=_cmd_summarize)

    p_exp = sub.add_parser("export", help="export the history DB as json or markdown (local only)")
    p_exp.add_argument("--db", help="history DB path (default: ~/.cliphist/cliphist.db)")
    p_exp.add_argument("--format", choices=("json", "md"), default="json", help="export format (default: json)")
    p_exp.add_argument("--out", help="write to FILE instead of stdout")
    p_exp.add_argument("--last", type=int, default=None, help="only export the most recent N entries")
    p_exp.add_argument("--redact", action="store_true", help="mask flagged entries in the export")
    p_exp.set_defaults(func=_cmd_export)

    p_demo = sub.add_parser("demo", help="run an end-to-end demo on tiny temporary snapshots")
    p_demo.set_defaults(func=_cmd_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, IsADirectoryError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def cli_entry() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    cli_entry()
