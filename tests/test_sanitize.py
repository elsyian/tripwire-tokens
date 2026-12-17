import unittest

from tripwire.sanitize import clean_text


class CleanTextTests(unittest.TestCase):
    def test_plain_text_is_untouched(self) -> None:
        self.assertEqual(clean_text("Mozilla/5.0 (X11) café"), "Mozilla/5.0 (X11) café")

    def test_crlf_cannot_forge_log_lines(self) -> None:
        out = clean_text("/t/x\r\n[ALERT] fake")
        self.assertNotIn("\n", out)
        self.assertNotIn("\r", out)
        self.assertEqual(out, "/t/x\\x0d\\x0a[ALERT] fake")

    def test_ansi_escape_is_neutralised(self) -> None:
        out = clean_text("\x1b[2J\x1b]0;pwned\x07")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        self.assertTrue(out.startswith("\\x1b[2J"))

    def test_c1_and_bidi_controls(self) -> None:
        out = clean_text("a\x9bb\u202ec\u2028d\ufeff")
        self.assertEqual(out, "a\\x9bb\\u202ec\\u2028d\\ufeff")

    def test_limit_and_none(self) -> None:
        self.assertEqual(clean_text("abcdef", 3), "abc")
        self.assertEqual(clean_text(None), "")
        self.assertEqual(clean_text(42), "42")


if __name__ == "__main__":
    unittest.main()
