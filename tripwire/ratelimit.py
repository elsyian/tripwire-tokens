"""Per-(token, source) alert throttling.

A scanner or a looping script that finds a decoy can hit it thousands of
times a minute. The first few hits are valuable; the rest would flood the
console, the alert log, chat channels and the SQLite file. :class:`AlertThrottle`
allows ``burst`` alerts per key in any ``window`` seconds and counts the
excess, so the next alert that *is* let through can say how many were
suppressed. Memory use is bounded by ``max_keys``.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Hashable


class AlertThrottle:
    """Sliding-window rate limiter keyed by e.g. ``(token_id, source_ip)``."""

    def __init__(
        self,
        burst: int = 5,
        window: float = 60.0,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if burst < 1 or window <= 0 or max_keys < 1:
            raise ValueError("burst and max_keys must be >= 1 and window > 0")
        self.burst = burst
        self.window = window
        self.max_keys = max_keys
        self._clock = clock
        self._lock = threading.Lock()
        self._events: OrderedDict[Hashable, deque[float]] = OrderedDict()
        self._suppressed: dict[Hashable, int] = {}

    def allow(self, key: Hashable) -> tuple[bool, int]:
        """Return ``(allowed, suppressed_since_last_allowed)`` for one event."""
        now = self._clock()
        with self._lock:
            times = self._events.get(key)
            if times is None:
                times = deque()
                self._events[key] = times
                while len(self._events) > self.max_keys:
                    old_key, _ = self._events.popitem(last=False)
                    self._suppressed.pop(old_key, None)
            else:
                self._events.move_to_end(key)
            while times and now - times[0] >= self.window:
                times.popleft()
            if len(times) >= self.burst:
                self._suppressed[key] = self._suppressed.get(key, 0) + 1
                return False, 0
            times.append(now)
            return True, self._suppressed.pop(key, 0)
