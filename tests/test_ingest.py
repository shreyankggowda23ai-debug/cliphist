import sqlite3
import tempfile
import unittest
from pathlib import Path

from cliphist import ingest_file, normalize_text, summarize
from cliphist.db import connect

FIXTURES = Path(__file__).parent / "fixtures"


class TestNormalize(unittest.TestCase):
    def test_crlf_and_trailing_whitespace(self):
        self.assertEqual(normalize_text("hello  \r\nworld\t\r\n"), "hello\nworld")

    def test_cr_only_and_blank_ends(self):
        self.assertEqual(normalize_text("\r\n\r\nhello\rworld\r\n\r\n"), "hello\nworld")


class TestIngest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db = Path(self._tmp.name) / "history.db"

    def _write(self, name, text):
        path = Path(self._tmp.name) / name
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    def test_ingest_txt_dedupes_within_and_across(self):
        src = self._write("snap.txt", "one entry\n\ntwo entry\n\none entry\n")
        report = ingest_file(src, db_path=self.db)
        self.assertEqual(report["added"], 2)
        self.assertEqual(report["duplicates"], 1)
        self.assertEqual(report["total"], 3)

    def test_times_seen_bumps_on_reingest(self):
        src = self._write("snap.txt", "repeat me\n")
        ingest_file(src, db_path=self.db)
        ingest_file(src, db_path=self.db)
        conn = connect(self.db)
        try:
            row = conn.execute("SELECT times_seen FROM entries WHERE content = 'repeat me'").fetchone()
        finally:
            conn.close()
        self.assertEqual(row["times_seen"], 2)

    def test_schema_version_pragma(self):
        self._write("snap.txt", "x\n")
        ingest_file(self._write("snap2.txt", "x\n"), db_path=self.db)
        conn = sqlite3.connect(str(self.db))
        try:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(version, 1)

    def test_empty_file_adds_nothing(self):
        src = self._write("empty.txt", "")
        report = ingest_file(src, db_path=self.db)
        self.assertEqual(report["added"], 0)
        self.assertEqual(report["total"], 0)
        self.assertEqual(summarize(db_path=self.db)["total"], 0)

    def test_malformed_jsonl_skipped_with_warning(self):
        src = self._write(
            "bad.jsonl",
            '{"content": "good entry"}\nthis is not json\n{"text": "also good"}\n',
        )
        report = ingest_file(src, db_path=self.db)
        self.assertEqual(report["added"], 2)
        self.assertEqual(report["skipped"], 1)
        self.assertTrue(any("malformed" in w for w in report["warnings"]))

    def test_ingest_jsonl_and_json_fixtures(self):
        report1 = ingest_file(FIXTURES / "sample.jsonl", db_path=self.db)
        self.assertEqual(report1["added"], 3)
        report2 = ingest_file(FIXTURES / "sample.json", db_path=self.db)
        self.assertEqual(report2["added"], 2)
        self.assertEqual(summarize(db_path=self.db)["total"], 5)

    def test_ingest_directory(self):
        sub = Path(self._tmp.name) / "snaps"
        sub.mkdir()
        (sub / "one.txt").write_text("dir entry one\n", encoding="utf-8")
        (sub / "two.md").write_text("dir entry two\n", encoding="utf-8")
        (sub / "ignore.bin").write_bytes(b"\x00\x01")
        report = ingest_file(sub, db_path=self.db)
        self.assertEqual(report["added"], 2)

    def test_ingest_stdin_text(self):
        report = ingest_file(db_path=self.db, stdin_text="stdin entry one\n\nstdin entry two\n")
        self.assertEqual(report["added"], 2)

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            ingest_file(Path(self._tmp.name) / "nope.txt", db_path=self.db)

    def test_summarize_counts_and_domains(self):
        ingest_file(FIXTURES / "a.txt", db_path=self.db)
        summary = summarize(db_path=self.db)
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["by_kind"]["url"], 1)
        self.assertEqual(summary["by_kind"]["email"], 1)
        self.assertEqual(summary["by_kind"]["long-token"], 1)
        self.assertEqual(summary["top_domains"][0]["domain"], "example.com")
        self.assertEqual(summary["flagged"], 1)
        self.assertGreater(summary["size"]["total_chars"], 0)


if __name__ == "__main__":
    unittest.main()
