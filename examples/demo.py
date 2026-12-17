"""End-to-end demo: plant decoys, trip them, look at the alerts.

Runs entirely on 127.0.0.1 inside a temporary directory and cleans up after
itself. Usage (from the repo root)::

    python examples/demo.py

The temporary directory is shown as ``$TMP`` so output can be shared without
leaking local paths or user names.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, TextIO

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tripwire.alerts import AlertSink
from tripwire.cli import main as cli
from tripwire.listener import make_server, serve_in_thread
from tripwire.registry import Registry
from tripwire.watcher import Watcher


def request(url: str, headers: dict[str, str]) -> int:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as err:
        err.close()
        return err.code


class RedactPaths:
    """Wrap a text stream, replacing the temp directory with ``$TMP``."""

    def __init__(self, stream: TextIO, *paths: Path) -> None:
        self._stream = stream
        self._needles: list[str] = []
        for path in paths:
            for text in (str(path), str(path.resolve())):
                self._needles += [text, json.dumps(text)[1:-1]]  # raw and JSON-escaped
        self._needles.sort(key=len, reverse=True)

    def write(self, text: str) -> int:
        for needle in self._needles:
            text = text.replace(needle, "$TMP")
        return self._stream.write(text)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def step(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> None:
    real_stdout = sys.stdout
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        sys.stdout = RedactPaths(real_stdout, tmpdir)
        old_cwd = os.getcwd()
        os.chdir(tmpdir)  # so `tripwire list` shows paths relative to it
        db = str(tmpdir / "tripwire.db")
        decoys = tmpdir / "decoys"
        decoys.mkdir()

        reg = Registry(db)
        server = make_server(reg, "127.0.0.1", 0, AlertSink(log_path=tmpdir / "alerts.jsonl"))
        serve_in_thread(server)
        base = server.url

        step("1. plant some decoys")
        cli(
            [
                "--db",
                db,
                "make",
                "url",
                "--label",
                "IT wiki - VPN notes",
                "--base-url",
                base,
                "-o",
                str(decoys / "vpn-notes.html"),
            ]
        )
        cli(
            [
                "--db",
                db,
                "make",
                "aws-creds",
                "--label",
                "jump box ~/.aws",
                "--base-url",
                base,
                "-o",
                str(decoys / "credentials"),
            ]
        )
        cli(
            [
                "--db",
                db,
                "make",
                "api-key",
                "--label",
                "billing service .env",
                "--base-url",
                base,
                "-o",
                str(decoys / ".env"),
            ]
        )
        cli(
            [
                "--db",
                db,
                "make",
                "docx",
                "--label",
                "HR share",
                "--title",
                "Salary Review 2027",
                "--base-url",
                base,
                "-o",
                str(decoys / "Salary Review 2027.docx"),
            ]
        )
        (decoys / "passwords.kdbx").write_bytes(os.urandom(256))
        cli(
            [
                "--db",
                db,
                "make",
                "file-watch",
                "--label",
                "KeePass decoy",
                "-o",
                str(decoys / "passwords.kdbx"),
            ]
        )

        tokens = {t.kind: t for t in reg.list_tokens()}

        step("2. an 'intruder' pokes around")
        request(f"{base}/t/{tokens['url'].id}", {"User-Agent": "Mozilla/5.0 (Windows NT 10.0) Edge/131"})
        request(
            f"{base}/api/v1/invoices",
            {"Authorization": f"Bearer {tokens['api-key'].secret}", "User-Agent": "python-requests/2.32"},
        )
        request(
            f"{base}/aws/",
            {
                "Authorization": f"AWS4-HMAC-SHA256 Credential={tokens['aws-creds'].secret}/20261217/"
                "eu-west-2/sts/aws4_request, SignedHeaders=host, Signature=00",
                "User-Agent": "aws-cli/2.17.0",
            },
        )
        request(f"{base}/t/{tokens['docx'].id}.gif", {"User-Agent": "Microsoft Office Word 2016"})
        with open(decoys / "passwords.kdbx", "ab") as fh:
            fh.write(b"tamper")
        Watcher(reg, AlertSink()).check_once()

        step("3. tripwire list")
        cli(["--db", db, "list"])
        step("4. tripwire hits")
        cli(["--db", db, "hits"])
        step("5. alerts.jsonl (first event, pretty-printed)")
        first = (tmpdir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()[0]
        print(json.dumps(json.loads(first), indent=2, sort_keys=True))

        server.shutdown()
        server.server_close()
        reg.close()
        sys.stdout = real_stdout
        os.chdir(old_cwd)
    print("\n[demo complete - listener stopped, temp files removed]")


if __name__ == "__main__":
    main()
