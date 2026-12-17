"""Alert fan-out: coloured console line, JSON-lines log and optional webhook."""

from __future__ import annotations

import json
import os
import sys
import threading
import urllib.request
from pathlib import Path
from typing import Any, TextIO

from tripwire.registry import Hit, Token

_RED = "\033[1;31m"
_YELLOW = "\033[33m"
_DIM = "\033[2m"
_RESET = "\033[0m"


def _enable_windows_ansi() -> bool:
    """Best-effort: switch the Windows console into VT mode so ANSI colours render."""
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:  # pragma: no cover - depends on host console
        return False


def build_event(token: Token, hit: Hit) -> dict[str, Any]:
    """Return the JSON event shape shared by the log file and the webhook."""
    return {
        "event": "tripwire.triggered",
        "hit_id": hit.id,
        "ts": hit.ts,
        "token": {"id": token.id, "kind": token.kind, "label": token.label, "path": token.path},
        "source_ip": hit.source_ip,
        "user_agent": hit.user_agent,
        "method": hit.method,
        "request_path": hit.path,
        "detail": hit.detail,
    }


class AlertSink:
    """Send each triggered token to the console, a JSONL log and/or a webhook.

    The webhook is *off* unless a URL is given. Delivery happens on a daemon
    thread so a slow receiver never blocks the listener.
    """

    def __init__(
        self,
        log_path: str | Path | None = None,
        webhook: str | None = None,
        stream: TextIO | None = None,
        color: bool | None = None,
        webhook_timeout: float = 5.0,
    ) -> None:
        self.log_path = Path(log_path) if log_path else None
        self.webhook = webhook
        self.stream = stream if stream is not None else sys.stdout
        if color is None:
            color = (
                hasattr(self.stream, "isatty")
                and self.stream.isatty()
                and "NO_COLOR" not in os.environ
                and _enable_windows_ansi()
            )
        self.color = bool(color)
        self.webhook_timeout = webhook_timeout
        self._lock = threading.Lock()

    def emit(self, token: Token, hit: Hit) -> dict[str, Any]:
        """Dispatch an alert for ``hit`` and return the event dict."""
        event = build_event(token, hit)
        self._print(event)
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self._lock, self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, sort_keys=True) + "\n")
        if self.webhook:
            threading.Thread(target=self._post, args=(event,), daemon=True).start()
        return event

    def _print(self, event: dict[str, Any]) -> None:
        tok = event["token"]
        head = f"[ALERT] {tok['kind']} token '{tok['label']}' ({tok['id']}) triggered"
        tail = f"  {event['ts']}  from {event['source_ip'] or '-'}  {event['method']} {event['request_path']}"
        extra = f"  {event['detail']}" if event["detail"] else ""
        ua = f"  ua: {event['user_agent']}" if event["user_agent"] else ""
        if self.color:
            text = f"{_RED}{head}{_RESET}\n{_YELLOW}{tail}{_RESET}" + (
                f"\n{_DIM}{(extra + ua).strip()}{_RESET}" if (extra or ua) else ""
            )
        else:
            text = head + "\n" + tail + (("\n  " + (extra + ua).strip()) if (extra or ua) else "")
        with self._lock:
            try:
                self.stream.write(text + "\n")
                self.stream.flush()
            except UnicodeEncodeError:  # e.g. a legacy Windows code page
                enc = getattr(self.stream, "encoding", None) or "ascii"
                self.stream.write(text.encode(enc, "replace").decode(enc) + "\n")

    def _post(self, event: dict[str, Any]) -> None:
        assert self.webhook
        req = urllib.request.Request(
            self.webhook,
            data=json.dumps(event).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "tripwire-tokens"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.webhook_timeout) as resp:
                resp.read()
        except Exception as exc:  # never let a webhook failure kill the listener
            sys.stderr.write(f"tripwire: webhook delivery failed: {exc}\n")
