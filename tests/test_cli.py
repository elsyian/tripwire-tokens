import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from tripwire.cli import main
from tripwire.registry import Registry


def run(*argv: str) -> "tuple[int, str]":
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        code = main(list(argv))
    return code, buf.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.db = str(self.dir / "t.db")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_make_list_revoke_cycle(self) -> None:
        code, out = run(
            "--db", self.db, "make", "url", "--label", "finance share", "-o", str(self.dir / "q3.md")
        )
        self.assertEqual(code, 0)
        self.assertIn("created url token", out)
        with Registry(self.db) as reg:
            token_id = reg.list_tokens()[0].id
        code, out = run("--db", self.db, "list")
        self.assertIn(token_id, out)
        code, out = run("--db", self.db, "revoke", token_id)
        self.assertEqual(code, 0)
        code, out = run("--db", self.db, "list")
        self.assertIn("no tokens yet", out)
        code, _ = run("--db", self.db, "revoke", token_id)
        self.assertEqual(code, 1)

    def test_watch_single_iteration(self) -> None:
        decoy = self.dir / "backup.key"
        decoy.write_text("x", encoding="utf-8")
        run("--db", self.db, "make", "file-watch", "--label", "key", "-o", str(decoy))
        decoy.write_text("changed!", encoding="utf-8")
        code, out = run("--db", self.db, "watch", "--iterations", "1", "--no-log")
        self.assertEqual(code, 0)
        self.assertIn("[ALERT] file-watch token 'key'", out)
        code, out = run("--db", self.db, "hits")
        self.assertIn("modified", out)

    def test_errors_are_friendly(self) -> None:
        code, out = run("--db", self.db, "make", "docx", "--label", "no output")
        self.assertEqual(code, 2)
        self.assertIn("need -o", out)
        code, out = run(
            "--db", self.db, "make", "file-watch", "--label", "x", "-o", str(self.dir / "missing")
        )
        self.assertEqual(code, 2)
        self.assertIn("not found", out)


if __name__ == "__main__":
    unittest.main()
