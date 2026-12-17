"""Abuse-case tests for the listener: framing, limits, reflection, throttling."""

from __future__ import annotations

import io
import json
import socket
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

from _util import must

from tripwire.alerts import AlertSink
from tripwire.dashboard import DASHBOARD_CSP
from tripwire.listener import (
    MAX_CANDIDATES,
    TripwireServer,
    _host_is_local,
    candidate_secrets,
    make_server,
    serve_in_thread,
)
from tripwire.ratelimit import AlertThrottle
from tripwire.registry import Registry


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class HardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.reg = Registry(Path(self.tmp.name) / "t.db")
        self.out = io.StringIO()
        self.clock = FakeClock()
        self.server: TripwireServer | None = None

    def tearDown(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        self.reg.close()
        self.tmp.cleanup()

    def start(self, **kwargs: Any) -> TripwireServer:
        kwargs.setdefault("throttle", AlertThrottle(burst=3, window=60, clock=self.clock))
        sink = AlertSink(stream=self.out, color=False)
        self.server = make_server(self.reg, "127.0.0.1", 0, sink, **kwargs)
        serve_in_thread(self.server)
        return self.server

    def raw(self, data: bytes) -> bytes:
        """Send raw bytes, return everything the server sends before closing."""
        assert self.server is not None
        port = self.server.server_address[1]
        chunks: list[bytes] = []
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            try:
                sock.sendall(data)
            except ConnectionError:  # server closed early (e.g. connection cap)
                return b""
            while True:
                try:
                    chunk = sock.recv(65536)
                except (ConnectionError, TimeoutError):
                    break
                if not chunk:
                    break
                chunks.append(chunk)
        return b"".join(chunks)

    def status(self, response: bytes) -> int:
        return int(response.split(b" ", 2)[1])

    # -- framing and size limits ------------------------------------------------
    def test_oversized_body_is_rejected_without_reading(self) -> None:
        self.start()
        resp = self.raw(b"POST /api/v1/x HTTP/1.1\r\nHost: a\r\nContent-Length: 999999999\r\n\r\nxx")
        self.assertEqual(self.status(resp), 413)
        self.assertIn(b"Connection: close", resp)

    def test_conflicting_content_length_is_rejected(self) -> None:
        self.start()
        req = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 5\r\n\r\nx"
        self.assertEqual(self.status(self.raw(req)), 400)
        req = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n"
        self.assertEqual(self.status(self.raw(req)), 400)

    def test_chunked_bodies_are_refused(self) -> None:
        self.start()
        req = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        self.assertEqual(self.status(self.raw(req)), 411)

    def test_long_path_and_huge_headers(self) -> None:
        self.start()
        resp = self.raw(b"GET /" + b"a" * 9000 + b" HTTP/1.1\r\nHost: a\r\n\r\n")
        self.assertEqual(self.status(resp), 414)
        headers = b"".join(b"X-Pad-%d: %s\r\n" % (i, b"b" * 1000) for i in range(20))
        resp = self.raw(b"GET / HTTP/1.1\r\nHost: a\r\n" + headers + b"\r\n")
        self.assertEqual(self.status(resp), 431)

    def test_body_within_limit_is_drained_and_keepalive_works(self) -> None:
        self.start()
        req = b"POST /healthz HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello"
        req += b"GET /healthz HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
        resp = self.raw(req)
        self.assertEqual(resp.count(b"HTTP/1.1 200"), 2)

    # -- no reflection -----------------------------------------------------------
    def test_error_pages_never_reflect_input(self) -> None:
        self.start()
        resp = self.raw(b"GET /<script>alert(1)</script> HTTP/9.9\r\n\r\n")
        self.assertNotIn(b"script", resp)
        self.assertNotIn(b"Python", resp)
        resp = self.raw(b"BREW /<svg/onload=x> HTTP/1.1\r\nHost: a\r\n\r\n")
        self.assertEqual(self.status(resp), 501)
        self.assertNotIn(b"svg", resp)
        self.assertNotIn(b"BREW", resp)

    def test_404_is_static(self) -> None:
        self.start()
        resp = self.raw(b"GET /%3Cb%3Ehello HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        self.assertEqual(self.status(resp), 404)
        self.assertNotIn(b"hello", resp)

    # -- throttling -------------------------------------------------------------
    def test_alert_flood_is_throttled_per_token_and_ip(self) -> None:
        self.start()
        tok = self.reg.create_token("url", "flood")
        for _ in range(10):
            self.raw(f"GET /t/{tok.id} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n".encode())
        self.assertEqual(len(self.reg.hits(token_id=tok.id, limit=100)), 3)
        self.assertEqual(self.out.getvalue().count("[ALERT]"), 3)
        self.clock.now += 61
        self.raw(f"GET /t/{tok.id} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n".encode())
        latest = self.reg.hits(token_id=tok.id)[0]
        self.assertIn("+7 similar suppressed", latest.detail)

    # -- source address and dashboard exposure ----------------------------------
    def test_trust_proxy_uses_rightmost_forwarded_for(self) -> None:
        self.start(trust_proxy=True)
        tok = self.reg.create_token("url", "xff")
        req = (
            f"GET /t/{tok.id} HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 6.6.6.6, 203.0.113.9\r\n"
            "Connection: close\r\n\r\n"
        )
        self.raw(req.encode())
        self.assertEqual(self.reg.hits(token_id=tok.id)[0].source_ip, "203.0.113.9")
        req = f"GET /t/{tok.id} HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: <evil>\r\nConnection: close\r\n\r\n"
        self.raw(req.encode())
        self.assertEqual(self.reg.hits(token_id=tok.id)[0].source_ip, "127.0.0.1")

    def test_dashboard_refuses_proxied_remote_clients(self) -> None:
        self.start(trust_proxy=True)
        req = b"GET /api/hits HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.7\r\n\r\n"
        self.assertEqual(self.status(self.raw(req)), 404)

    def test_dashboard_blocks_dns_rebinding_host(self) -> None:
        self.start()
        req = b"GET /api/hits HTTP/1.1\r\nHost: attacker.example:8088\r\nConnection: close\r\n\r\n"
        self.assertEqual(self.status(self.raw(req)), 404)
        req = b"GET /api/hits HTTP/1.1\r\nHost: localhost:8088\r\nConnection: close\r\n\r\n"
        self.assertEqual(self.status(self.raw(req)), 200)

    def test_dashboard_csp_is_strict(self) -> None:
        self.start()
        resp = self.raw(b"GET /dashboard HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        self.assertIn(b"X-Content-Type-Options: nosniff", resp)
        self.assertNotIn("unsafe-inline", DASHBOARD_CSP)
        self.assertIn("script-src 'sha256-", DASHBOARD_CSP)
        self.assertIn("frame-ancestors 'none'", DASHBOARD_CSP)
        body = resp.split(b"\r\n\r\n", 1)[1]
        self.assertIn(b"<script>", body)

    def test_hits_api_masks_secrets_and_drops_meta(self) -> None:
        self.start()
        self.reg.create_token("api-key", "k", secret="sk_int_supersecretvalue", meta={"endpoint": "x"})
        resp = self.raw(b"GET /api/hits HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        data = json.loads(resp.split(b"\r\n\r\n", 1)[1])
        self.assertNotIn(b"supersecretvalue", resp)
        self.assertNotIn("meta", data["tokens"][0])

    # -- connection cap -----------------------------------------------------------
    def test_connection_cap_closes_excess_connections(self) -> None:
        server = self.start(max_connections=1)
        port = server.server_address[1]
        idle = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            time.sleep(0.3)  # let the server accept it and take the only slot
            resp = self.raw(b"GET /healthz HTTP/1.1\r\nHost: a\r\n\r\n")
            self.assertEqual(resp, b"")
        finally:
            idle.close()
        deadline = time.time() + 5
        while time.time() < deadline:
            resp = self.raw(b"GET /healthz HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            if resp:
                break
            time.sleep(0.05)
        self.assertEqual(self.status(resp), 200)

    def test_secret_in_query_still_detected_and_logged_safely(self) -> None:
        self.start()
        tok = self.reg.create_token("api-key", "k", secret="sk_int_q")
        req = (
            b"GET /x?api_key=sk_int_q HTTP/1.1\r\nHost: a\r\nUser-Agent: evil\x1b[2J\r\n"
            b"Connection: close\r\n\r\n"
        )
        self.raw(req)
        hit = self.reg.hits(token_id=tok.id)[0]
        self.assertNotIn("\x1b", hit.user_agent)
        self.assertNotIn("\x1b", self.out.getvalue())
        self.assertEqual(must(self.reg.get(tok.id)).trigger_count, 1)


class HelperTests(unittest.TestCase):
    def test_candidate_secrets_are_capped(self) -> None:
        query = "&".join(f"key=k{i}" for i in range(200))
        self.assertEqual(len(candidate_secrets({}, query)), MAX_CANDIDATES)
        self.assertEqual(candidate_secrets({}, "key=" + "a" * 5000), [])

    def test_invalid_basic_auth_is_ignored(self) -> None:
        self.assertEqual(candidate_secrets({"Authorization": "Basic !!!notbase64"}, ""), [])

    def test_host_is_local(self) -> None:
        for host in ("localhost", "LOCALHOST:8088", "127.0.0.1:1", "127.9.9.9", "[::1]:8088", "::1"):
            self.assertTrue(_host_is_local(host), host)
        for host in ("", "evil.example", "10.0.0.1:8088", "[2001:db8::1]:80", "localhost.evil.example"):
            self.assertFalse(_host_is_local(host), host)


class ThrottleTests(unittest.TestCase):
    def test_window_and_suppressed_count(self) -> None:
        clock = FakeClock()
        throttle = AlertThrottle(burst=2, window=10, clock=clock)
        self.assertEqual(throttle.allow("k"), (True, 0))
        self.assertEqual(throttle.allow("k"), (True, 0))
        self.assertEqual(throttle.allow("k"), (False, 0))
        self.assertEqual(throttle.allow("other"), (True, 0))
        clock.now += 10
        self.assertEqual(throttle.allow("k"), (True, 1))

    def test_memory_is_bounded(self) -> None:
        throttle = AlertThrottle(burst=1, window=60, max_keys=3, clock=FakeClock())
        for i in range(10):
            throttle.allow(i)
        self.assertEqual(len(throttle._events), 3)

    def test_rejects_bad_settings(self) -> None:
        with self.assertRaises(ValueError):
            AlertThrottle(burst=0)


if __name__ == "__main__":
    unittest.main()
