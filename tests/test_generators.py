import configparser
import os
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from xml.dom import minidom

from _util import must

from tripwire import generators as gen
from tripwire.registry import Registry

BASE = "http://127.0.0.1:9999"


class GeneratorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.reg = Registry(self.dir / "t.db")

    def tearDown(self) -> None:
        self.reg.close()
        self.tmp.cleanup()

    def test_url_wrappers(self) -> None:
        for name in ("decoy.html", "shortcut.url", "notes.md", "plain.txt"):
            made = gen.make_url(self.reg, name, base_url=BASE, output=self.dir / name)
            text = (self.dir / name).read_text(encoding="utf-8")
            self.assertIn(f"{BASE}/t/{made.token.id}", text, name)
            self.assertEqual(must(self.reg.get(made.token.id)).path, str((self.dir / name).resolve()))
        shortcut = configparser.ConfigParser()
        shortcut.read(self.dir / "shortcut.url", encoding="utf-8")
        self.assertTrue(shortcut["InternetShortcut"]["URL"].startswith(BASE + "/t/"))
        self.assertIn("<img src=", (self.dir / "decoy.html").read_text(encoding="utf-8"))

    def test_aws_creds_format(self) -> None:
        made = gen.make_aws_creds(self.reg, "jump box", base_url=BASE, output=self.dir / "credentials")
        cfg = configparser.ConfigParser()
        cfg.read(self.dir / "credentials", encoding="utf-8")
        key_id = cfg["default"]["aws_access_key_id"]
        self.assertRegex(key_id, r"^AKIA[A-Z2-7]{16}$")
        self.assertEqual(len(cfg["default"]["aws_secret_access_key"]), 40)
        tok = must(self.reg.find_by_secret(key_id))
        self.assertEqual(tok.id, made.token.id)
        self.assertTrue(tok.meta["watch"])
        self.assertIn("sha256", tok.meta["baseline"])

    def test_api_key_env_file(self) -> None:
        made = gen.make_api_key(self.reg, "billing .env", base_url=BASE, output=self.dir / ".env")
        text = (self.dir / ".env").read_text(encoding="utf-8")
        key = must(re.search(r"BILLING_API_KEY=(\S+)", text)).group(1)
        self.assertTrue(key.startswith("sk_int_"))
        self.assertEqual(must(self.reg.find_by_secret(key)).id, made.token.id)
        self.assertIn(f"{BASE}/api/v1", text)

    def _assert_valid_ooxml(self, path: Path, rels_part: str, token_id: str) -> None:
        self.assertTrue(zipfile.is_zipfile(path))
        with zipfile.ZipFile(path) as zf:
            self.assertIsNone(zf.testzip())
            for name in zf.namelist():
                if name.endswith((".xml", ".rels")):
                    minidom.parseString(zf.read(name))  # raises if malformed
            rels = zf.read(rels_part).decode("utf-8")
        self.assertIn(f"{BASE}/t/{token_id}.gif", rels)
        self.assertIn('TargetMode="External"', rels)

    def test_docx_contains_token_url(self) -> None:
        made = gen.make_docx(self.reg, "HR share", base_url=BASE, output=self.dir / "Salaries.docx")
        self._assert_valid_ooxml(self.dir / "Salaries.docx", "word/_rels/document.xml.rels", made.token.id)
        with zipfile.ZipFile(self.dir / "Salaries.docx") as zf:
            self.assertIn('r:link="rIdTw1"', zf.read("word/document.xml").decode())

    def test_xlsx_contains_token_url(self) -> None:
        made = gen.make_xlsx(
            self.reg, "finance", base_url=BASE, output=self.dir / "Budget.xlsx", title="FY27 Budget"
        )
        self._assert_valid_ooxml(
            self.dir / "Budget.xlsx", "xl/drawings/_rels/drawing1.xml.rels", made.token.id
        )

    def test_office_requires_output(self) -> None:
        with self.assertRaises(ValueError):
            gen.make_docx(self.reg, "no path", base_url=BASE)

    def test_file_watch_registers_baseline(self) -> None:
        decoy = self.dir / "passwords.kdbx"
        decoy.write_bytes(os.urandom(64))
        made = gen.make_file_watch(self.reg, "keepass decoy", decoy)
        tok = must(self.reg.get(made.token.id))
        self.assertEqual(tok.kind, "file-watch")
        self.assertEqual(tok.meta["baseline"]["size"], 64)
        with self.assertRaises(FileNotFoundError):
            gen.make_file_watch(self.reg, "missing", self.dir / "nope")


if __name__ == "__main__":
    unittest.main()
