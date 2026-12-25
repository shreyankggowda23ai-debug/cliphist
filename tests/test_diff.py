import json
import tempfile
import unittest
from pathlib import Path

from cliphist import diff_snapshots, ingest_file

FIXTURES = Path(__file__).parent / "fixtures"


class TestDiff(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_diff_fixture_files(self):
        result = diff_snapshots(FIXTURES / "a.txt", FIXTURES / "b.txt")
        self.assertEqual(result["added_count"], 2)
        self.assertEqual(result["removed_count"], 2)
        self.assertEqual(result["common_count"], 2)
        self.assertIn("https://example.org/news/release-1", result["added"])
        self.assertIn("alice@example.com", result["removed"])
        self.assertIn("https://example.com/docs/getting-started", result["common"])

    def test_identical_snapshots_have_no_changes(self):
        result = diff_snapshots(FIXTURES / "a.txt", FIXTURES / "a.txt")
        self.assertEqual(result["added_count"], 0)
        self.assertEqual(result["removed_count"], 0)
        self.assertEqual(result["common_count"], 4)

    def test_diff_accepts_entry_lists(self):
        result = diff_snapshots(["one", "two"], ["two", "three"])
        self.assertEqual(result["added"], ["three"])
        self.assertEqual(result["removed"], ["one"])
        self.assertEqual(result["common"], ["two"])

    def test_diff_limit_caps_lists_not_counts(self):
        result = diff_snapshots(FIXTURES / "a.txt", FIXTURES / "b.txt", limit=1)
        self.assertEqual(result["added_count"], 2)
        self.assertEqual(len(result["added"]), 1)
        self.assertTrue(result["truncated"])

    def test_diff_redact_masks_secret(self):
        a = self.root / "a.txt"
        b = self.root / "b.txt"
        a.write_text("FAKEDEMOSECRET0123456789abcdef\n", encoding="utf-8")
        b.write_text("nothing new here\n", encoding="utf-8")
        plain = diff_snapshots(a, b)
        self.assertIn("FAKEDEMOSECRET0123456789abcdef", plain["removed"])
        redacted = diff_snapshots(a, b, redact=True)
        self.assertNotIn("FAKEDEMOSECRET0123456789abcdef", redacted["removed"][0])
        self.assertTrue(redacted["removed"][0].startswith("[REDACTED"))

    def test_diff_two_databases_and_json_export(self):
        db_a = self.root / "a.db"
        db_b = self.root / "b.db"
        ingest_file(FIXTURES / "a.txt", db_path=db_a)
        ingest_file(FIXTURES / "b.txt", db_path=db_b)
        self.assertEqual(diff_snapshots(db_a, db_b)["added_count"], 2)

        # A `cliphist export --format json` file must diff like a snapshot.
        export = self.root / "export-b.json"
        from cliphist.db import fetch_all

        rows = fetch_all(db_b)
        payload = {
            "tool": "cliphist",
            "version": 1,
            "count": len(rows),
            "entries": [{"hash": r["hash"], "content": r["content"]} for r in rows],
        }
        export.write_text(json.dumps(payload), encoding="utf-8")
        result = diff_snapshots(FIXTURES / "a.txt", export)
        self.assertEqual(result["added_count"], 2)
        self.assertEqual(result["common_count"], 2)


if __name__ == "__main__":
    unittest.main()
