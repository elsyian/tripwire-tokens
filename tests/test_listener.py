import base64
import io
import json
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from _util import must

from tripwire import generators as gen
from tripwire.alerts import AlertSink
from tripwire.listener import PIXEL_GIF, candidate_secrets, make_server, serve_in_thread
from tripwire.registry import Registry


class ListenerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.reg = Registry(self.dir / "t.db")
        self.out = io.StringIO()
        self.sink = AlertSink(log_path=self.dir / "alerts.jsonl", stream=self.out, color=False)
        self.server = make_server(self.reg, "127.0.0.1", 0, self.sink)
        self.thread = serve_in_thread(self.server)
        self.base = self.server.url

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.reg.close()
        self.tmp.cleanup()

    def _req(self, path: str, headers=None, method: str = "GET"):  # type: ignore[no-untyped-def]
        req = urllib.request.Request(self.base + path, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as err:
            try:
                return err.code, err.read(), dict(err.headers)
            finally:
                err.close()

    def test_url_token_hit_is_recorded(self) -> None:
        made = gen.make_url(self.reg, "finance share", base_url=self.base)
        status, body, headers = self._req(f"/t/{made.token.id}", {"User-Agent": "unit-test/1.0"})
        self.assertEqual(status, 200)
        self.assertEqual(body, PIXEL_GIF)
        self.assertEqual(headers["Content-Type"], "image/gif")
        hits = self.reg.hits(token_id=made.token.id)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source_ip, "127.0.0.1")
        self.assertEqual(hits[0].user_agent, "unit-test/1.0")
        self.assertIn("finance share", self.out.getvalue())
        event = json.loads((self.dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(event["token"]["id"], made.token.id)

    def test_office_suffix_url_matches(self) -> None:
        tok = self.reg.create_token("docx", "doc")
        self._req(f"/t/{tok.id}.gif")
        self.assertEqual(must(self.reg.get(tok.id)).trigger_count, 1)

    def test_unknown_and_revoked_tokens_look_identical(self) -> None:
        tok = self.reg.create_token("url", "old")
        self.reg.revoke(tok.id)
        a = self._req(f"/t/{tok.id}")
        b = self._req("/t/deadbeefdeadbeef")
        self.assertEqual((a[0], a[1]), (b[0], b[1]))
        self.assertEqual(must(self.reg.get(tok.id)).trigger_count, 0)
        self.assertEqual(self.out.getvalue(), "")

    def test_api_key_use_is_detected(self) -> None:
        made = gen.make_api_key(self.reg, "billing", base_url=self.base, output=self.dir / ".env")
        key = made.token.secret
        status, body, _ = self._req("/api/v1/invoices", {"Authorization": f"Bearer {key}"})
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body)["error"], "unauthorized")
        status, _, _ = self._req("/api/v1/users", {"X-API-Key": key}, method="POST")
        hits = self.reg.hits(token_id=made.token.id)
        self.assertEqual(len(hits), 2)
        self.assertIn("presented to /api/v1", hits[0].detail)

    def test_wrong_api_key_is_not_an_alert(self) -> None:
        gen.make_api_key(self.reg, "billing", base_url=self.base)
        self._req("/api/v1/invoices", {"Authorization": "Bearer sk_int_wrong"})
        self.assertEqual(self.reg.hits(), [])

    def test_aws_sigv4_key_is_detected(self) -> None:
        made = gen.make_aws_creds(self.reg, "jump box", base_url=self.base)
        auth = (
            f"AWS4-HMAC-SHA256 Credential={made.token.secret}/20261217/eu-west-2/sts/aws4_request, "
            "SignedHeaders=host;x-amz-date, Signature=00"
        )
        status, body, _ = self._req("/aws/", {"Authorization": auth}, method="POST")
        self.assertEqual(status, 403)
        self.assertIn(b"InvalidClientTokenId", body)
        self.assertEqual(must(self.reg.get(made.token.id)).trigger_count, 1)

    def test_dashboard_and_hits_api(self) -> None:
        tok = self.reg.create_token("url", "dash")
        self._req(f"/t/{tok.id}")
        status, body, headers = self._req("/dashboard")
        self.assertEqual(status, 200)
        self.assertIn(b"tripwire", body)
        self.assertIn("Content-Security-Policy", headers)
        status, body, _ = self._req("/api/hits")
        data = json.loads(body)
        self.assertEqual(data["tokens"][0]["trigger_count"], 1)
        self.assertEqual(data["hits"][0]["token_id"], tok.id)

    def test_server_header_is_boring(self) -> None:
        _, _, headers = self._req("/healthz")
        self.assertEqual(headers["Server"].strip(), "nginx")


class SecretExtractionTests(unittest.TestCase):
    def test_basic_auth_and_query(self) -> None:
        basic = base64.b64encode(b"svc:hunter2").decode()
        found = candidate_secrets(
            {"Authorization": f"Basic {basic}"}, "api_key=abc&X-Amz-Credential=AKIAXX/2026"
        )
        self.assertEqual(found, ["svc", "hunter2", "abc", "AKIAXX"])


class WebhookTests(unittest.TestCase):
    """The webhook receiver is itself a tripwire listener on loopback - no external network."""

    def test_webhook_posts_json(self) -> None:
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        received = []

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *a: object) -> None:
                pass

        hook = HTTPServer(("127.0.0.1", 0), Receiver)
        t = threading.Thread(target=hook.serve_forever, daemon=True)
        t.start()
        with tempfile.TemporaryDirectory() as tmp:
            reg = Registry(Path(tmp) / "t.db")
            tok = reg.create_token("url", "hooked")
            sink = AlertSink(
                webhook=f"http://127.0.0.1:{hook.server_address[1]}/hook", stream=io.StringIO(), color=False
            )
            sink.emit(tok, reg.record_hit(tok.id, source_ip="10.1.1.1"))
            deadline = time.time() + 5
            while not received and time.time() < deadline:
                time.sleep(0.05)
            reg.close()
        hook.shutdown()
        hook.server_close()
        self.assertEqual(received[0]["token"]["label"], "hooked")
        self.assertEqual(received[0]["source_ip"], "10.1.1.1")


if __name__ == "__main__":
    unittest.main()
