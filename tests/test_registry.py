import os
import sqlite3
import stat
import tempfile
import unittest

from _util import must

from tripwire.registry import Registry, mask, secret_digest


class RegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.reg = Registry(os.path.join(self.tmp.name, "t.db"))

    def tearDown(self) -> None:
        self.reg.close()
        self.tmp.cleanup()

    def test_create_and_get(self) -> None:
        tok = self.reg.create_token("url", "finance share")
        self.assertEqual(len(tok.id), 16)
        got = must(self.reg.get(tok.id))
        self.assertIsNotNone(got)
        self.assertEqual(got.label, "finance share")
        self.assertTrue(got.active)
        self.assertEqual(got.trigger_count, 0)

    def test_unknown_kind_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.reg.create_token("pdf", "nope")

    def test_ids_are_unique(self) -> None:
        ids = {self.reg.create_token("url", f"t{i}").id for i in range(50)}
        self.assertEqual(len(ids), 50)

    def test_find_by_secret(self) -> None:
        tok = self.reg.create_token("api-key", "env", secret="sk_int_abc")
        self.assertEqual(must(self.reg.find_by_secret("sk_int_abc")).id, tok.id)
        self.assertIsNone(self.reg.find_by_secret("other"))
        self.assertIsNone(self.reg.find_by_secret(""))

    def test_record_hit_increments_counter(self) -> None:
        tok = self.reg.create_token("url", "x")
        self.reg.record_hit(tok.id, source_ip="10.0.0.5", user_agent="curl/8", method="GET", path="/t/x")
        self.reg.record_hit(tok.id, source_ip="10.0.0.6")
        self.assertEqual(must(self.reg.get(tok.id)).trigger_count, 2)
        hits = self.reg.hits(token_id=tok.id)
        self.assertEqual([h.source_ip for h in hits], ["10.0.0.6", "10.0.0.5"])

    def test_revoke_and_list(self) -> None:
        a = self.reg.create_token("url", "a")
        b = self.reg.create_token("url", "b")
        self.assertTrue(self.reg.revoke(a.id))
        self.assertFalse(self.reg.revoke(a.id))
        active = [t.id for t in self.reg.list_tokens()]
        self.assertEqual(active, [b.id])
        self.assertEqual(len(self.reg.list_tokens(include_revoked=True)), 2)

    def test_mask_hides_secret(self) -> None:
        self.assertEqual(mask("AKIAABCDEFGHIJKLMNOP"), "AKIA************")
        tok = self.reg.create_token("api-key", "k", secret="sk_int_secretvalue")
        self.assertNotIn("secretvalue", str(tok.to_dict()))

    def test_secret_is_looked_up_by_digest(self) -> None:
        tok = self.reg.create_token("api-key", "k", secret="sk_int_lookup")
        with sqlite3.connect(self.reg.db_path) as conn:
            row = conn.execute("SELECT secret_hash FROM tokens WHERE id = ?", (tok.id,)).fetchone()
        conn.close()
        self.assertEqual(row[0], secret_digest("sk_int_lookup"))
        self.assertIsNone(self.reg.find_by_secret("sk_int_looku"))
        self.assertIsNone(self.reg.find_by_secret("sk_int_lookup "))

    def test_hit_fields_are_sanitised_and_capped(self) -> None:
        tok = self.reg.create_token("url", "x")
        hit = self.reg.record_hit(
            tok.id, source_ip="1.2.3.4", user_agent="ua\x1b[31m" + "A" * 2000, method="GET", path="/t/\r\nX"
        )
        self.assertNotIn("\x1b", hit.user_agent)
        self.assertEqual(len(hit.user_agent), 512)
        self.assertEqual(hit.path, "/t/\\x0d\\x0aX")
        stored = self.reg.hits(token_id=tok.id)[0]
        self.assertEqual(stored.path, hit.path)

    def test_sql_metacharacters_are_data(self) -> None:
        tok = self.reg.create_token("url", "x'); DROP TABLE tokens;--")
        self.reg.record_hit(tok.id, path="/t/' OR '1'='1")
        self.assertEqual(must(self.reg.get(tok.id)).label, "x'); DROP TABLE tokens;--")
        self.assertIsNone(self.reg.find_by_secret("' OR '1'='1"))
        self.assertEqual(len(self.reg.list_tokens(kind="url' OR '1'='1")), 0)

    def test_hits_limit_is_clamped(self) -> None:
        tok = self.reg.create_token("url", "x")
        for _ in range(3):
            self.reg.record_hit(tok.id)
        self.assertEqual(len(self.reg.hits(limit=-1)), 1)

    @unittest.skipIf(os.name == "nt", "POSIX permission bits")
    def test_new_database_is_owner_only(self) -> None:
        mode = stat.S_IMODE(os.stat(self.reg.db_path).st_mode)
        self.assertEqual(mode & 0o077, 0)

    def test_old_schema_is_migrated(self) -> None:
        path = os.path.join(self.tmp.name, "old.db")
        conn = sqlite3.connect(path)
        conn.executescript(
            "CREATE TABLE tokens (id TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL,"
            " created TEXT NOT NULL, secret TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '',"
            " meta TEXT NOT NULL DEFAULT '{}', trigger_count INTEGER NOT NULL DEFAULT 0,"
            " active INTEGER NOT NULL DEFAULT 1);"
            "CREATE INDEX idx_tokens_secret ON tokens(secret);"
            "INSERT INTO tokens (id, kind, label, created, secret)"
            " VALUES ('abcd1234abcd1234', 'api-key', 'old', '2026-01-01T00:00:00+00:00', 'sk_old');"
        )
        conn.commit()
        conn.close()
        with Registry(path) as old:
            self.assertEqual(must(old.find_by_secret("sk_old")).id, "abcd1234abcd1234")


if __name__ == "__main__":
    unittest.main()
