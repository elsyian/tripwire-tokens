"""Polling watcher for planted decoy files.

Every watched token stores a *baseline* (atime, mtime, size, sha256). Each
poll compares the current ``stat`` against it:

* ``mtime``/``size`` change -> re-hash; a changed hash means "modified"
* ``atime`` change only     -> "accessed" (subject to OS atime policy)
* file vanished             -> "deleted"

Reading the file to hash it can itself bump the access time, so the baseline
is re-stat'ed *after* hashing to avoid the watcher tripping over itself.
"""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple, Union

if TYPE_CHECKING:  # pragma: no cover
    from tripwire.alerts import AlertSink
    from tripwire.registry import Registry, Token


def sha256_file(path: Union[str, Path], chunk: int = 65536) -> str:
    """Return the hex SHA-256 of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            digest.update(block)
    return digest.hexdigest()


def snapshot(path: Union[str, Path], with_hash: bool = False) -> Dict[str, Any]:
    """Return a stat snapshot of ``path`` (hash optional, stat taken after hashing)."""
    digest = sha256_file(path) if with_hash else None
    st = os.stat(path)
    snap: Dict[str, Any] = {"atime_ns": st.st_atime_ns, "mtime_ns": st.st_mtime_ns, "size": st.st_size}
    if digest is not None:
        snap["sha256"] = digest
    return snap


def compare(baseline: Dict[str, Any], path: Union[str, Path]) -> Tuple[List[str], Optional[Dict[str, Any]]]:
    """Compare ``path`` with ``baseline``.

    Returns ``(changes, new_baseline)``; ``changes`` is empty when nothing
    happened and ``new_baseline`` is ``None`` when the file is gone.
    """
    if not os.path.exists(path):
        return ["deleted"], None
    current = snapshot(path)
    changes: List[str] = []
    if current["mtime_ns"] != baseline.get("mtime_ns") or current["size"] != baseline.get("size"):
        current = snapshot(path, with_hash=True)
        if current["sha256"] != baseline.get("sha256"):
            changes.append(f"modified (size {baseline.get('size')} -> {current['size']})")
        else:
            changes.append("touched (mtime changed, content identical)")
    else:
        current["sha256"] = baseline.get("sha256")
        if current["atime_ns"] != baseline.get("atime_ns"):
            changes.append("accessed (atime changed)")
    return changes, current


class Watcher:
    """Poll every active token that has a watch baseline."""

    def __init__(self, registry: "Registry", sink: Optional["AlertSink"] = None) -> None:
        self.registry = registry
        self.sink = sink

    def watched_tokens(self) -> List["Token"]:
        return [t for t in self.registry.list_tokens() if t.meta.get("watch") and t.path]

    def check_once(self) -> List[Dict[str, Any]]:
        """Run a single poll; record and emit a hit per changed file."""
        events: List[Dict[str, Any]] = []
        for token in self.watched_tokens():
            baseline = token.meta.get("baseline") or {}
            if baseline.get("missing"):
                if not os.path.exists(token.path):
                    continue  # already alerted on deletion
                baseline = {}
            changes, new_baseline = compare(baseline, token.path)
            if not changes:
                continue
            detail = "; ".join(changes)
            hit = self.registry.record_hit(token.id, source_ip="local", user_agent="tripwire-watch",
                                           method="FILE", path=token.path, detail=detail)
            token.meta["baseline"] = new_baseline if new_baseline is not None else {"missing": True}
            self.registry.update_meta(token.id, token.meta)
            event = {"token_id": token.id, "label": token.label, "path": token.path, "detail": detail}
            if self.sink:
                token.trigger_count += 1
                self.sink.emit(token, hit)
            events.append(event)
        return events

    def run(self, interval: float = 2.0, iterations: Optional[int] = None) -> None:
        """Poll forever (or ``iterations`` times), sleeping ``interval`` seconds between polls."""
        n = 0
        while iterations is None or n < iterations:
            self.check_once()
            n += 1
            if iterations is None or n < iterations:
                time.sleep(interval)
