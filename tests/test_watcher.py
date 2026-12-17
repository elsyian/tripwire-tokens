import contextlib
import io
import os
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from _util import must

from tripwire import generators as gen
from tripwire import watcher as watcher_mod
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

    def test_recreated_file_is_reported(self) -> None:
        self.decoy.unlink()
        self.watcher.check_once()
        self.decoy.write_text("new content", encoding="utf-8")
        events = self.watcher.check_once()
        self.assertEqual(events[0]["detail"], "recreated")
        self.assertEqual(self.watcher.check_once(), [])

    def test_unreadable_file_does_not_stop_polling(self) -> None:
        other = self.dir / "other.txt"
        other.write_text("x", encoding="utf-8")
        gen.make_file_watch(self.reg, "other", other)
        other.write_text("changed", encoding="utf-8")
        err = io.StringIO()
        real = watcher_mod.snapshot

        def flaky(path: str | Path, with_hash: bool = False) -> dict[str, Any]:
            if Path(path) == self.decoy.resolve():
                raise PermissionError("denied")
            return real(path, with_hash)

        with mock.patch.object(watcher_mod, "snapshot", flaky), contextlib.redirect_stderr(err):
            events = self.watcher.check_once()
        self.assertEqual([e["label"] for e in events], ["other"])
        self.assertIn("PermissionError", err.getvalue())

    def test_watch_alert_path_is_sanitised_on_console(self) -> None:
        weird = self.dir / "bait.txt"
        weird.write_text("x", encoding="utf-8")
        tok = gen.make_file_watch(self.reg, "label\x1b[31m", weird).token
        weird.write_text("yy", encoding="utf-8")
        self.watcher.check_once()
        self.assertNotIn("\x1b", self.out.getvalue())
        self.assertEqual(must(self.reg.get(tok.id)).trigger_count, 1)


if __name__ == "__main__":
    unittest.main()
