import io
import os
import tempfile
import time
import unittest
from pathlib import Path

from _util import must

from tripwire import generators as gen
from tripwire.alerts import AlertSink
from tripwire.registry import Registry
from tripwire.watcher import Watcher, compare, snapshot


class WatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.reg = Registry(self.dir / "t.db")
        self.decoy = self.dir / "vpn-backup-keys.txt"
        self.decoy.write_text("root:changeme\n", encoding="utf-8")
        self.token = gen.make_file_watch(self.reg, "vpn keys", self.decoy).token
        self.out = io.StringIO()
        self.watcher = Watcher(self.reg, AlertSink(stream=self.out, color=False))

    def tearDown(self) -> None:
        self.reg.close()
        self.tmp.cleanup()

    def test_quiet_when_untouched(self) -> None:
        self.assertEqual(self.watcher.check_once(), [])
        self.assertEqual(self.watcher.check_once(), [])

    def test_detects_modification(self) -> None:
        with open(self.decoy, "a", encoding="utf-8") as fh:
            fh.write("admin:admin\n")
        events = self.watcher.check_once()
        self.assertEqual(len(events), 1)
        self.assertIn("modified", events[0]["detail"])
        self.assertEqual(must(self.reg.get(self.token.id)).trigger_count, 1)
        self.assertIn("[ALERT]", self.out.getvalue())
        # Baseline was updated: the same change doesn't alert twice.
        self.assertEqual(self.watcher.check_once(), [])

    def test_detects_access_time_change(self) -> None:
        st = os.stat(self.decoy)
        os.utime(self.decoy, ns=(st.st_atime_ns + 5_000_000_000, st.st_mtime_ns))
        events = self.watcher.check_once()
        self.assertEqual(len(events), 1)
        self.assertIn("accessed", events[0]["detail"])

    def test_detects_deletion_once(self) -> None:
        self.decoy.unlink()
        events = self.watcher.check_once()
        self.assertEqual(events[0]["detail"], "deleted")
        self.assertEqual(self.watcher.check_once(), [])

    def test_revoked_tokens_are_not_watched(self) -> None:
        self.reg.revoke(self.token.id)
        self.decoy.write_text("changed", encoding="utf-8")
        self.assertEqual(self.watcher.check_once(), [])

    def test_generated_creds_are_watched_too(self) -> None:
        made = gen.make_api_key(self.reg, "env", output=self.dir / ".env")
        time.sleep(0.01)
        (self.dir / ".env").write_text("tampered\n", encoding="utf-8")
        ids = [e["token_id"] for e in self.watcher.check_once()]
        self.assertIn(made.token.id, ids)

    def test_compare_touch_without_content_change(self) -> None:
        base = snapshot(self.decoy, with_hash=True)
        st = os.stat(self.decoy)
        os.utime(self.decoy, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
        changes, _ = compare(base, self.decoy)
        self.assertTrue(changes[0].startswith("touched"))


if __name__ == "__main__":
    unittest.main()
