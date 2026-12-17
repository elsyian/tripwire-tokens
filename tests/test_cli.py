import contextlib
import io
import os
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

    def test_hits_table_neutralises_control_characters(self) -> None:
        with Registry(self.db) as reg:
            tok = reg.create_token("url", "x")
            reg._conn.execute(  # simulate a row written by an older, unsanitised version
                "INSERT INTO hits (token_id, ts, path, detail) VALUES (?, ?, ?, ?)",
                (tok.id, "2026-01-01T00:00:00+00:00", "/t", "evil\x1b[2J"),
            )
            reg._conn.commit()
        code, out = run("--db", self.db, "hits")
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", out)
        self.assertIn("\\x1b[2J", out)

    def test_bad_arguments_are_rejected(self) -> None:
        for argv in (
            ["hits", "--limit", "0"],
            ["list", "--type", "pdf"],
            ["listen", "--alert-burst", "0"],
            ["watch", "--syslog-facility", "kern"],
        ):
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf), self.assertRaises(SystemExit):
                main(["--db", self.db, *argv])

    def test_watch_rejects_non_http_webhook(self) -> None:
        code, out = run("--db", self.db, "watch", "--iterations", "1", "--no-log", "--webhook", "file:///x")
        self.assertEqual(code, 2)
        self.assertIn("http", out)

    def test_watch_with_syslog_sink(self) -> None:
        import socket

        decoy = self.dir / "k.txt"
        decoy.write_text("x", encoding="utf-8")
        run("--db", self.db, "make", "file-watch", "--label", "k", "-o", str(decoy))
        decoy.write_text("xyz", encoding="utf-8")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rx:
            rx.bind(("127.0.0.1", 0))
            rx.settimeout(5)
            target = f"127.0.0.1:{rx.getsockname()[1]}"
            code, out = run(
                "--db",
                self.db,
                "watch",
                "--iterations",
                "1",
                "--no-log",
                "--syslog",
                target,
                "--syslog-severity",
                "alert",
            )
            data, _ = rx.recvfrom(4096)
        self.assertEqual(code, 0)
        self.assertIn("syslog", out)
        self.assertTrue(data.startswith(b"<129>1 "))  # local0 * 8 + alert(1)

    def test_list_shows_paths_relative_to_cwd(self) -> None:
        from tripwire.cli import _display_path

        here = os.path.join(os.getcwd(), "decoys", "x.txt")
        self.assertEqual(_display_path(here), os.path.join("decoys", "x.txt"))
        outside = os.path.abspath(os.path.join(os.getcwd(), "..", "elsewhere.txt"))
        self.assertEqual(_display_path(outside), outside)
        self.assertEqual(_display_path(""), "")


if __name__ == "__main__":
    unittest.main()
