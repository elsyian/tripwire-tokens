"""HTTP listener that turns requests touching a token into alerts.

Routes
------
``/t/<id>[.ext][/...]``  URL / document beacons -> 1x1 GIF
``/api/v1/*``            decoy REST API -> 401 JSON (alerts if a decoy key is used)
``/aws/*``               decoy AWS-style endpoint -> AWS-style XML error
``/dashboard``           live dashboard (loopback clients only by default)
``/api/hits``            JSON feed for the dashboard (loopback only by default)
``/healthz``             liveness probe

Any request on any path that carries a registered secret (bearer token,
``X-API-Key``, basic-auth password, SigV4 credential, ``api_key`` query
parameter) is also treated as a trigger.

Only request metadata is recorded. Nothing is sent back to, or run against,
whoever trips a token.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
import threading
from collections.abc import Iterable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from tripwire.alerts import AlertSink
from tripwire.dashboard import DASHBOARD_HTML
from tripwire.registry import Hit, Registry, Token

# Smallest valid transparent GIF (43 bytes).
PIXEL_GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

_TOKEN_PATH = re.compile(r"^/t/([0-9a-fA-F]{8,64})(?:\.[A-Za-z0-9]{1,5})?(?:/.*)?$")
_SIGV4_CRED = re.compile(r"Credential=([A-Z0-9]{16,128})/")
_MAX_BODY = 64 * 1024


def candidate_secrets(headers, query: str) -> list[str]:  # type: ignore[no-untyped-def]
    """Pull every string that *might* be a planted secret out of a request."""
    found: list[str] = []
    auth = headers.get("Authorization", "") or ""
    scheme, _, value = auth.partition(" ")
    scheme_l = scheme.lower()
    if scheme_l in ("bearer", "token"):
        found.append(value.strip())
    elif scheme_l == "basic":
        try:
            user, _, pw = base64.b64decode(value.strip()).decode("utf-8", "replace").partition(":")
            found.extend([user, pw])
        except (binascii.Error, ValueError):
            pass
    elif scheme_l.startswith("aws4-"):
        found.extend(_SIGV4_CRED.findall(auth))
    elif auth:
        found.append(auth.strip())
    for header in ("X-API-Key", "Api-Key", "X-Auth-Token"):
        if headers.get(header):
            found.append(headers[header].strip())
    params = parse_qs(query, keep_blank_values=False)
    for name in ("api_key", "apikey", "key", "access_token", "token", "AWSAccessKeyId"):
        found.extend(params.get(name, []))
    for cred in params.get("X-Amz-Credential", []):
        found.append(cred.split("/", 1)[0])
    seen, out = set(), []
    for s in found:
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


class TripwireServer(ThreadingHTTPServer):
    """``ThreadingHTTPServer`` that carries the registry and alert sink."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        registry: Registry,
        sink: AlertSink | None = None,
        public_dashboard: bool = False,
        trust_proxy: bool = False,
    ) -> None:
        super().__init__(address, TripwireHandler)
        self.registry = registry
        self.sink = sink
        self.public_dashboard = public_dashboard
        self.trust_proxy = trust_proxy

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"


class TripwireHandler(BaseHTTPRequestHandler):
    """Request handler. Looks like a boring web server to the outside world."""

    server: TripwireServer
    server_version = "nginx"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # -- plumbing ----------------------------------------------------------
    def log_message(self, format: str, *args: object) -> None:
        """Silence default stderr access logging; alerts are our log."""

    def _client_ip(self) -> str:
        if self.server.trust_proxy:
            fwd = self.headers.get("X-Forwarded-For", "")
            if fwd:
                return fwd.split(",")[0].strip()
        return self.client_address[0]

    def _is_loopback(self) -> bool:
        try:
            return ipaddress.ip_address(self.client_address[0]).is_loopback
        except ValueError:
            return False

    def _send(
        self, status: int, body: bytes, content_type: str, extra: Iterable[tuple[str, str]] = ()
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _drain_body(self) -> None:
        try:
            length = min(int(self.headers.get("Content-Length") or 0), _MAX_BODY)
        except ValueError:
            length = 0
        if length:
            self.rfile.read(length)

    def _trigger(self, token: Token, detail: str = "") -> Hit | None:
        if not token.active:
            return None
        hit = self.server.registry.record_hit(
            token.id,
            source_ip=self._client_ip(),
            user_agent=self.headers.get("User-Agent", ""),
            method=self.command,
            path=self.path,
            detail=detail,
        )
        if self.server.sink:
            token.trigger_count += 1
            self.server.sink.emit(token, hit)
        return hit

    # -- dispatch ----------------------------------------------------------
    def _handle(self) -> None:
        self._drain_body()
        parts = urlsplit(self.path)
        path = parts.path
        registry = self.server.registry

        # 1) Any request presenting a planted secret, on any path.
        secret_token: Token | None = None
        for candidate in candidate_secrets(self.headers, parts.query):
            secret_token = registry.find_by_secret(candidate)
            if secret_token:
                self._trigger(secret_token, detail=f"{secret_token.kind} presented to {path}")
                break

        # 2) Beacon URLs.
        m = _TOKEN_PATH.match(path)
        if m:
            token = registry.get(m.group(1).lower())
            if token and (secret_token is None or token.id != secret_token.id):
                self._trigger(token, detail="beacon fetched")
            # Same response for known, unknown and revoked ids: don't leak validity.
            self._send(200, PIXEL_GIF, "image/gif")
            return

        if path.startswith("/api/v1"):
            body = json.dumps({"error": "unauthorized", "message": "invalid or expired API key"}).encode()
            self._send(401, body, "application/json", [("WWW-Authenticate", 'Bearer realm="api"')])
            return

        if path.startswith("/aws"):
            body = (
                b'<?xml version="1.0" encoding="UTF-8"?>\n<ErrorResponse><Error><Type>Sender</Type>'
                b"<Code>InvalidClientTokenId</Code><Message>The security token included in the request "
                b"is invalid.</Message></Error><RequestId>00000000-0000-0000-0000-000000000000</RequestId>"
                b"</ErrorResponse>"
            )
            self._send(403, body, "text/xml")
            return

        if path == "/healthz":
            self._send(200, b"ok\n", "text/plain")
            return

        if path in ("/dashboard", "/dashboard/", "/api/hits"):
            if not (self.server.public_dashboard or self._is_loopback()):
                self._send(404, b"not found\n", "text/plain")
                return
            if path == "/api/hits":
                self._send(200, self._hits_json(parts.query), "application/json")
            else:
                self._send(
                    200,
                    DASHBOARD_HTML.encode("utf-8"),
                    "text/html; charset=utf-8",
                    [
                        (
                            "Content-Security-Policy",
                            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
                        )
                    ],
                )
            return

        self._send(404, b"not found\n", "text/plain")

    def _hits_json(self, query: str) -> bytes:
        try:
            limit = max(1, min(500, int(parse_qs(query).get("limit", ["50"])[0])))
        except ValueError:
            limit = 50
        registry = self.server.registry
        data = {
            "tokens": [t.to_dict() for t in registry.list_tokens()],
            "hits": [h.to_dict() for h in registry.hits(limit=limit)],
        }
        for t in data["tokens"]:
            t.pop("meta", None)
        return json.dumps(data).encode("utf-8")

    def do_GET(self) -> None:
        self._handle()

    def do_HEAD(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def do_PUT(self) -> None:
        self._handle()

    def do_DELETE(self) -> None:
        self._handle()

    def do_PATCH(self) -> None:
        self._handle()


def make_server(
    registry: Registry,
    host: str = "127.0.0.1",
    port: int = 8088,
    sink: AlertSink | None = None,
    public_dashboard: bool = False,
    trust_proxy: bool = False,
) -> TripwireServer:
    """Create (but don't start) a listener. Use ``port=0`` for an ephemeral port."""
    return TripwireServer((host, port), registry, sink, public_dashboard, trust_proxy)


def serve_in_thread(server: TripwireServer) -> threading.Thread:
    """Start ``server.serve_forever`` on a daemon thread (handy for tests and demos)."""
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    thread.start()
    return thread
