import os
import tempfile
import unittest

from _util import must

from tripwire.registry import Registry, mask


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


if __name__ == "__main__":
    unittest.main()
