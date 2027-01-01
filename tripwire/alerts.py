"""Alert fan-out: console, JSON-lines log, JSON webhook, Slack-style webhook, syslog.

Only the console and (by default) the JSONL log are enabled out of the box;
every network sink is opt-in. Network delivery runs on one background worker
with a bounded queue, so a slow or dead receiver can never block the listener
and an alert flood can't spawn unbounded threads.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import socket
import sys
import threading
import time
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import urlsplit

from tripwire import __version__
from tripwire.registry import Hit, Token
from tripwire.sanitize import clean_text

_RED = "\033[1;31m"
_YELLOW = "\033[33m"
_DIM = "\033[2m"
_RESET = "\033[0m"

USER_AGENT = f"tripwire-tokens/{__version__}"

# RFC 5424 numeric codes.
SYSLOG_FACILITIES = {
    "user": 1,
    "daemon": 3,
    "auth": 4,
    "authpriv": 10,
    "local0": 16,
    "local1": 17,
    "local2": 18,
    "local3": 19,
    "local4": 20,
    "local5": 21,
    "local6": 22,
    "local7": 23,
}
SYSLOG_SEVERITIES = {"emerg": 0, "alert": 1, "crit": 2, "err": 3, "warning": 4, "notice": 5, "info": 6}
# 32473 is the IANA example enterprise number reserved for documentation (RFC 5612).
SYSLOG_SD_ID = "tripwire@32473"
SYSLOG_MAX_BYTES = 2048  # RFC 5426: receivers SHOULD accept 2048-byte datagrams


def _enable_windows_ansi() -> bool:
    """Best-effort: switch the Windows console into VT mode so ANSI colours render."""
    # sys.platform rather than os.name: type checkers use it to skip Windows-only APIs.
    if sys.platform != "win32":
        return True
    try:  # pragma: no cover - depends on host console
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:  # pragma: no cover - depends on host console
        return False


def want_color(stream: TextIO) -> bool:
    """Colour if ``FORCE_COLOR`` is set or the stream is a TTY - unless ``NO_COLOR`` is set.

    Follows the https://no-color.org and https://force-color.org conventions.
    """
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return bool(hasattr(stream, "isatty") and stream.isatty() and _enable_windows_ansi())


def validate_http_url(url: str) -> str:
    """Return ``url`` if it is an absolute http(s) URL, else raise ``ValueError``.

    Stops ``file://``, ``ftp://`` and friends reaching :func:`urllib.request.urlopen`.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("webhook URLs must be absolute http:// or https:// URLs")
    return url


def redact_url(url: str) -> str:
    """Show only scheme and host of a URL: webhook paths are often secrets."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.hostname or ''}/..."


def parse_hostport(value: str, default_port: int = 514) -> tuple[str, int]:
    """Parse ``host``, ``host:port`` or ``[v6]:port``."""
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest.lstrip(":")
    elif value.count(":") == 1:
        host, _, port = value.partition(":")
    else:
        host, port = value, ""
    if not host:
        raise ValueError(f"invalid syslog target {value!r}")
    try:
        port_num = int(port) if port else default_port
    except ValueError:
        raise ValueError(f"invalid syslog port in {value!r}") from None
    if not 0 < port_num < 65536:
        raise ValueError(f"invalid syslog port in {value!r}")
    return host, port_num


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


def summary_line(event: dict[str, Any]) -> str:
    """One-line, sanitised human summary of an event."""
    tok = event["token"]
    return clean_text(
        f"tripwire: {tok['kind']} token '{tok['label']}' ({tok['id']}) triggered from "
        f"{event['source_ip'] or '-'}: {event['method']} {event['request_path']}"
        + (f" - {event['detail']}" if event["detail"] else "")
    )


def slack_payload(event: dict[str, Any]) -> dict[str, Any]:
    """Slack incoming-webhook body (also accepted by Mattermost / Rocket.Chat).

    ``&``, ``<`` and ``>`` are escaped as Slack requires, so attacker-supplied
    text can't create mentions (``<!channel>``) or links.
    """
    text = summary_line(event)
    if event.get("user_agent"):
        text += f" (ua: {clean_text(event['user_agent'])})"
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return {"text": ":rotating_light: " + text}


def _sd_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def _syslog_hostname() -> str:
    name = "".join(ch for ch in socket.gethostname() if 33 <= ord(ch) <= 126)
    return name[:255] or "-"


def format_syslog(
    event: dict[str, Any],
    facility: int = SYSLOG_FACILITIES["local0"],
    severity: int = SYSLOG_SEVERITIES["warning"],
    hostname: str | None = None,
    procid: int | None = None,
) -> bytes:
    """Render an event as one RFC 5424 message (no trailing newline)."""
    pri = facility * 8 + severity
    ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    tok = event["token"]
    params = {
        "token_id": tok["id"],
        "kind": tok["kind"],
        "label": tok["label"],
        "src": event["source_ip"],
        "method": event["method"],
        "hit_id": str(event["hit_id"]),
    }
    sd = (
        "["
        + SYSLOG_SD_ID
        + "".join(f' {k}="{_sd_escape(clean_text(v, 256))}"' for k, v in params.items())
        + "]"
    )
    header = (
        f"<{pri}>1 {ts} {hostname or _syslog_hostname()} tripwire "
        f"{procid if procid is not None else os.getpid()} TRIGGERED {sd} "
    )
    msg = summary_line(event).encode("utf-8")
    raw = header.encode("utf-8") + b"\xef\xbb\xbf" + msg  # BOM marks MSG as UTF-8
    if len(raw) > SYSLOG_MAX_BYTES:
        raw = raw[:SYSLOG_MAX_BYTES].decode("utf-8", "ignore").encode("utf-8")
    return raw


class SyslogSender:
    """Send RFC 5424 messages over UDP (RFC 5426)."""

    def __init__(
        self,
        target: str,
        facility: str = "local0",
        severity: str = "warning",
    ) -> None:
        if facility not in SYSLOG_FACILITIES:
            raise ValueError(f"unknown syslog facility {facility!r}")
        if severity not in SYSLOG_SEVERITIES:
            raise ValueError(f"unknown syslog severity {severity!r}")
        self.host, self.port = parse_hostport(target)
        self.facility = SYSLOG_FACILITIES[facility]
        self.severity = SYSLOG_SEVERITIES[severity]

    def send(self, event: dict[str, Any]) -> None:
        data = format_syslog(event, self.facility, self.severity)
        info = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_DGRAM)[0]
        with socket.socket(info[0], socket.SOCK_DGRAM) as sock:
            sock.sendto(data, info[4])


def post_json(url: str, payload: dict[str, Any], timeout: float) -> None:
    """POST ``payload`` as JSON to an http(s) URL (validated)."""
    req = urllib.request.Request(  # noqa: S310 - scheme checked by validate_http_url
        validate_http_url(url),
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - validated above
        resp.read(4096)


class _Dispatcher:
    """One daemon worker draining a bounded queue of delivery jobs."""

    def __init__(self, maxsize: int = 1000) -> None:
        self._queue: queue.Queue[tuple[str, Callable[[], None]]] = queue.Queue(maxsize)
        self._thread = threading.Thread(target=self._run, name="tripwire-alerts", daemon=True)
        self._thread.start()

    def submit(self, name: str, job: Callable[[], None]) -> None:
        try:
            self._queue.put_nowait((name, job))
        except queue.Full:
            sys.stderr.write(f"tripwire: {name} queue full, alert dropped\n")

    def _run(self) -> None:
        while True:
            name, job = self._queue.get()
            try:
                job()
            except Exception as exc:  # never let a delivery failure kill the worker
                # Don't print the exception text: it can contain the webhook URL.
                sys.stderr.write(f"tripwire: {name} delivery failed ({type(exc).__name__})\n")
            finally:
                self._queue.task_done()

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until queued jobs are done; ``True`` if the queue drained in time."""
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)
        return True


class AlertSink:
    """Send each triggered token to the console, a JSONL log and any configured network sinks."""

    def __init__(
        self,
        log_path: str | Path | None = None,
        webhook: str | None = None,
        stream: TextIO | None = None,
        color: bool | None = None,
        webhook_timeout: float = 5.0,
        slack_webhook: str | None = None,
        syslog: str | SyslogSender | None = None,
    ) -> None:
        self.log_path = Path(log_path) if log_path else None
        self.webhook = validate_http_url(webhook) if webhook else None
        self.slack_webhook = validate_http_url(slack_webhook) if slack_webhook else None
        if isinstance(syslog, str):
            syslog = SyslogSender(syslog)
        self.syslog = syslog
        self.stream = stream if stream is not None else sys.stdout
        if color is None:
            color = want_color(self.stream)
        self.color = bool(color)
        self.webhook_timeout = webhook_timeout
        self._lock = threading.Lock()
        self._dispatcher: _Dispatcher | None = None

    def _dispatch(self, name: str, job: Callable[[], None]) -> None:
        if self._dispatcher is None:
            self._dispatcher = _Dispatcher()
        self._dispatcher.submit(name, job)

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait for pending network deliveries (used by tests and on shutdown)."""
        return self._dispatcher.flush(timeout) if self._dispatcher else True

    def emit(self, token: Token, hit: Hit) -> dict[str, Any]:
        """Dispatch an alert for ``hit`` and return the event dict."""
        event = build_event(token, hit)
        self._print(event)
        if self.log_path:
            self._append_log(self.log_path, event)
        if self.webhook:
            url = self.webhook
            self._dispatch("webhook", lambda: post_json(url, event, self.webhook_timeout))
        if self.slack_webhook:
            slack_url = self.slack_webhook
            payload = slack_payload(event)
            self._dispatch("slack", lambda: post_json(slack_url, payload, self.webhook_timeout))
        if self.syslog:
            sender = self.syslog
            self._dispatch("syslog", lambda: sender.send(event))
        return event

    def _append_log(self, log_path: Path, event: dict[str, Any]) -> None:
        """Append one JSON line; a new log file is created owner-only (0600)."""
        log_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(event, sort_keys=True) + "\n"
        with self._lock:
            fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line)

    def _print(self, event: dict[str, Any]) -> None:
        tok = event["token"]
        label = clean_text(tok["label"])
        head = f"[ALERT] {tok['kind']} token '{label}' ({tok['id']}) triggered"
        tail = (
            f"  {event['ts']}  from {clean_text(event['source_ip']) or '-'}  "
            f"{clean_text(event['method'])} {clean_text(event['request_path'])}"
        )
        extra = f"  {clean_text(event['detail'])}" if event["detail"] else ""
        ua = f"  ua: {clean_text(event['user_agent'])}" if event["user_agent"] else ""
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
                with contextlib.suppress(OSError):
                    self.stream.flush()
