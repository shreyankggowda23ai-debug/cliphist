import unittest

from cliphist import classify
from cliphist.heuristics import redact_entry


class TestClassify(unittest.TestCase):
    def test_url_kind_and_domain(self):
        result = classify("see https://Example.COM/docs/getting-started now")
        self.assertEqual(result["kind"], "url")
        self.assertEqual(result["domains"], ["example.com"])
        self.assertIn("url", result["flags"])

    def test_www_url_domain(self):
        result = classify("visit www.example.org/page")
        self.assertEqual(result["kind"], "url")
        self.assertEqual(result["domains"], ["www.example.org"])

    def test_email_kind(self):
        result = classify("write to alice@example.com please")
        self.assertEqual(result["kind"], "email")
        self.assertIn("email", result["flags"])

    def test_long_token_possible_secret(self):
        result = classify("FAKEDEMOSECRET0123456789abcdef")
        self.assertEqual(result["kind"], "long-token")
        self.assertIn("possible-secret", result["flags"])

    def test_credential_assignment_flagged(self):
        result = classify("api_key=FAKEKEY1234567890abcdef")
        self.assertIn("possible-secret", result["flags"])

    def test_long_plain_sentence_not_secret(self):
        text = (
            "This is a perfectly ordinary sentence that happens to be "
            "fairly long because it contains many common words in a row."
        )
        result = classify(text)
        self.assertEqual(result["kind"], "plain")
        self.assertNotIn("possible-secret", result["flags"])

    def test_control_chars_flagged(self):
        result = classify("hello\x01world")
        self.assertIn("control-chars", result["flags"])

    def test_plain_text(self):
        result = classify("just a short note")
        self.assertEqual(result["kind"], "plain")
        self.assertEqual(result["domains"], [])
        self.assertEqual(result["flags"], [])

    def test_redact_masks_only_flagged(self):
        secret = "FAKEDEMOSECRET0123456789abcdef"
        redacted = redact_entry(secret)
        self.assertTrue(redacted.startswith("[REDACTED"))
        self.assertNotIn("FAKEDEMOSECRET", redacted)
        self.assertEqual(redact_entry("https://example.com/x"), "https://example.com/x")


if __name__ == "__main__":
    unittest.main()
