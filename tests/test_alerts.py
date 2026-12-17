"""Alert sinks: console safety, JSONL, webhooks and syslog - loopback only."""

from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import stat
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from tripwire.alerts import (
    SYSLOG_SD_ID,
    AlertSink,
    SyslogSender,
    _Dispatcher,
    build_event,
    format_syslog,
    parse_hostport,
    redact_url,
    slack_payload,
    validate_http_url,
    want_color,
)
from tripwire.registry import Hit, Token


def sample(label: str = "finance share", path: str = "/t/abc", ua: str = "curl/8") -> tuple[Token, Hit]:
    token = Token(id="0123456789abcdef", kind="url", label=label, created="2026-12-17T00:00:00+00:00")
    hit = Hit(1, token.id, "2026-12-17T00:00:01+00:00", "192.0.2.7", ua, "GET", path, "beacon fetched")
    return token, hit


class Receiver:
    """Tiny loopback HTTP server that records POSTed JSON bodies."""

    def __init__(self) -> None:
        received: list[Any] = []
        self.received = received

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/services/T000/B000/secretpath"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class ConsoleTests(unittest.TestCase):
    def test_console_output_is_sanitised(self) -> None:
        out = io.StringIO()
        token, hit = sample(label="evil\x1b[2Jlabel", path="/t/x\r\n[ALERT] forged", ua="ua\x07")
        AlertSink(stream=out, color=False).emit(token, hit)
        text = out.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)
        self.assertEqual(text.count("[ALERT]"), 2)  # the real one + the escaped literal text
        self.assertEqual(len(text.strip().splitlines()), 3)

    def test_colour_environment_conventions(self) -> None:
        stream = io.StringIO()
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1"}, clear=False):
            os.environ.pop("NO_COLOR", None)
            self.assertTrue(want_color(stream))
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1", "NO_COLOR": "1"}):
            self.assertFalse(want_color(stream))
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(want_color(stream))  # StringIO is not a TTY

    def test_colour_mode(self) -> None:
        out = io.StringIO()
        AlertSink(stream=out, color=True).emit(*sample())
        self.assertIn("\x1b[1;31m[ALERT]", out.getvalue())


class JsonlTests(unittest.TestCase):
    def test_log_lines_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "sub" / "alerts.jsonl"
            sink = AlertSink(log_path=log, stream=io.StringIO(), color=False)
            sink.emit(*sample())
            sink.emit(*sample(path="/t/x\ny"))
            lines = log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[0])["event"], "tripwire.triggered")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(log).st_mode) & 0o077, 0)


class WebhookTests(unittest.TestCase):
    def setUp(self) -> None:
        self.receiver = Receiver()

    def tearDown(self) -> None:
        self.receiver.close()

    def test_json_webhook(self) -> None:
        sink = AlertSink(webhook=self.receiver.url, stream=io.StringIO(), color=False)
        sink.emit(*sample())
        self.assertTrue(sink.flush(5))
        self.assertEqual(self.receiver.received[0]["token"]["label"], "finance share")

    def test_slack_webhook_escapes_markup(self) -> None:
        sink = AlertSink(slack_webhook=self.receiver.url, stream=io.StringIO(), color=False)
        sink.emit(*sample(label="<!channel> look", ua="<https://evil.example|click>"))
        self.assertTrue(sink.flush(5))
        text = self.receiver.received[0]["text"]
        self.assertIn("&lt;!channel&gt;", text)
        self.assertNotIn("<", text)
        self.assertIn("192.0.2.7", text)

    def test_failed_delivery_does_not_raise(self) -> None:
        port = self.receiver.server.server_address[1]
        self.receiver.close()
        sink = AlertSink(webhook=f"http://127.0.0.1:{port}/gone", stream=io.StringIO(), webhook_timeout=1)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            sink.emit(*sample())
            self.assertTrue(sink.flush(5))
        self.assertIn("webhook delivery failed", err.getvalue())
        self.assertNotIn("/gone", err.getvalue())
        self.receiver = Receiver()  # for tearDown

    def test_only_http_schemes_are_allowed(self) -> None:
        for bad in ("file:///etc/passwd", "ftp://x/y", "javascript:alert(1)", "/relative", "http://"):
            with self.assertRaises(ValueError, msg=bad):
                validate_http_url(bad)
        with self.assertRaises(ValueError):
            AlertSink(webhook="file:///etc/passwd")
        self.assertEqual(validate_http_url("https://hooks.example/x"), "https://hooks.example/x")

    def test_redact_url_hides_path(self) -> None:
        self.assertEqual(
            redact_url("https://hooks.slack.com/services/T/B/SECRET"), "https://hooks.slack.com/..."
        )


class SyslogTests(unittest.TestCase):
    def test_rfc5424_format(self) -> None:
        token, hit = sample(label='q"uote]\\', path="/t/x\r\nforged")
        msg = format_syslog(build_event(token, hit), facility=16, severity=4, hostname="sensor1", procid=42)
        header, _, body = msg.partition(b"\xef\xbb\xbf")
        text = header.decode()
        self.assertTrue(text.startswith("<132>1 "))  # local0 (16) * 8 + warning (4)
        parts = text.split(" ", 7)
        self.assertEqual(parts[2:6], ["sensor1", "tripwire", "42", "TRIGGERED"])
        self.assertRegex(parts[1], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
        self.assertIn(f"[{SYSLOG_SD_ID} token_id=", text)
        self.assertIn('label="q\\"uote\\]\\\\"', text)
        self.assertNotIn(b"\n", msg)
        self.assertIn(b"triggered from 192.0.2.7", body)

    def test_long_messages_are_truncated(self) -> None:
        token, hit = sample(path="/" + "a" * 5000)
        self.assertLessEqual(len(format_syslog(build_event(token, hit))), 2048)

    def test_udp_delivery_to_local_socket(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rx:
            rx.bind(("127.0.0.1", 0))
            rx.settimeout(5)
            sink = AlertSink(syslog=f"127.0.0.1:{rx.getsockname()[1]}", stream=io.StringIO(), color=False)
            sink.emit(*sample())
            self.assertTrue(sink.flush(5))
            data, _ = rx.recvfrom(4096)
        self.assertTrue(data.startswith(b"<132>1 "))
        self.assertIn(b"TRIGGERED", data)

    def test_parse_hostport_and_validation(self) -> None:
        self.assertEqual(parse_hostport("siem.local"), ("siem.local", 514))
        self.assertEqual(parse_hostport("10.0.0.5:1514"), ("10.0.0.5", 1514))
        self.assertEqual(parse_hostport("[::1]:5514"), ("::1", 5514))
        for bad in ("", ":514", "host:notaport", "host:70000"):
            with self.assertRaises(ValueError, msg=bad):
                parse_hostport(bad)
        with self.assertRaises(ValueError):
            SyslogSender("x", facility="kern")
        with self.assertRaises(ValueError):
            SyslogSender("x", severity="loud")


class DispatcherTests(unittest.TestCase):
    def test_full_queue_drops_instead_of_blocking(self) -> None:
        gate = threading.Event()
        done: list[int] = []
        dispatcher = _Dispatcher(maxsize=1)

        def block() -> None:
            gate.wait(10)

        dispatcher.submit("t", block)  # occupies the worker...
        deadline = time.monotonic() + 5
        while dispatcher._queue.qsize() and time.monotonic() < deadline:
            time.sleep(0.01)  # ...once it has been picked up
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            dispatcher.submit("t", lambda: done.append(1))  # fills the queue
            dispatcher.submit("t", lambda: done.append(2))  # dropped
        self.assertIn("queue full", err.getvalue())
        self.assertFalse(dispatcher.flush(0.1))
        gate.set()
        self.assertTrue(dispatcher.flush(5))
        self.assertIn(1, done)
        self.assertNotIn(2, done)

    def test_slack_payload_shape(self) -> None:
        payload = slack_payload(build_event(*sample()))
        self.assertEqual(list(payload), ["text"])


if __name__ == "__main__":
    unittest.main()
