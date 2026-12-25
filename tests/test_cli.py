import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cliphist.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db = str(Path(self._tmp.name) / "history.db")

    def test_demo_smoke(self):
        code, out, _err = run_cli(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("Demo", out)
        self.assertIn("Added (in B only): 2", out)
        self.assertIn("Removed (in A only): 2", out)
        self.assertIn("Total entries: 6", out)

    def test_cli_ingest_summarize_export_json(self):
        code, out, _ = run_cli(["ingest", str(FIXTURES / "a.txt"), "--db", self.db])
        self.assertEqual(code, 0)
        self.assertIn("Added: 4", out)

        code, out, _ = run_cli(["summarize", "--db", self.db])
        self.assertEqual(code, 0)
        self.assertIn("Total entries: 4", out)
        self.assertIn("example.com: 1", out)

        out_file = Path(self._tmp.name) / "export.json"
        code, _out, err = run_cli(["export", "--db", self.db, "--format", "json", "--out", str(out_file)])
        self.assertEqual(code, 0)
        self.assertIn("Warning", err)  # fixture A contains a flagged fake secret
        data = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertEqual(data["count"], 4)

    def test_cli_export_redact_and_markdown(self):
        run_cli(["ingest", str(FIXTURES / "a.txt"), "--db", self.db])
        code, out, _ = run_cli(["export", "--db", self.db, "--format", "json", "--redact"])
        self.assertEqual(code, 0)
        self.assertIn("[REDACTED", out)
        self.assertNotIn("FAKEDEMOSECRET0123456789abcdef", out)

        code, out, _ = run_cli(["export", "--db", self.db, "--format", "md"])
        self.assertEqual(code, 0)
        self.assertIn("# Cliphist export", out)

    def test_cli_diff_listing_and_limit(self):
        code, out, _ = run_cli(["diff", str(FIXTURES / "a.txt"), str(FIXTURES / "b.txt"), "--limit", "1"])
        self.assertEqual(code, 0)
        self.assertIn("Added (in B only): 2", out)
        self.assertIn("Deploy checklist for staging (fake)", out)
        self.assertIn("truncated", out)

    def test_cli_missing_file_is_error_not_traceback(self):
        code, _out, err = run_cli(["ingest", str(Path(self._tmp.name) / "missing.txt"), "--db", self.db])
        self.assertEqual(code, 2)
        self.assertIn("Error", err)

    def test_cli_summarize_last(self):
        run_cli(["ingest", str(FIXTURES / "a.txt"), "--db", self.db])
        code, out, _ = run_cli(["summarize", "--db", self.db, "--last", "2"])
        self.assertEqual(code, 0)
        self.assertIn("Total entries: 2", out)


if __name__ == "__main__":
    unittest.main()
