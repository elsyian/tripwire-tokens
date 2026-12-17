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
whoever trips a token, and no response ever echoes request data.

Hardening summary
-----------------
* request line, total header size and body size are capped; oversized or
  ambiguous requests (chunked bodies, conflicting ``Content-Length``) are
  rejected and the connection closed, so the keep-alive stream can't desync;
* sockets time out after :attr:`TripwireHandler.timeout` seconds and the
  number of concurrent connections is bounded (slow-loris resistance);
* error pages are static - Python's default error page, which reflects the
  offending request line, is never used;
* alerts are throttled per (token, source IP) by :class:`AlertThrottle`;
* all stored/logged fields are sanitised in :meth:`Registry.record_hit`;
* secrets are matched by digest plus constant-time comparison.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
import socket
import sys
import threading
from collections.abc import Iterable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Protocol
from urllib.parse import parse_qs, urlsplit

from tripwire.alerts import AlertSink
from tripwire.dashboard import DASHBOARD_CSP, DASHBOARD_HTML
from tripwire.ratelimit import AlertThrottle
from tripwire.registry import Hit, Registry, Token

# Smallest valid transparent GIF (43 bytes).
PIXEL_GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

MAX_PATH = 8 * 1024  # bytes in the request target
MAX_HEADER_BYTES = 16 * 1024  # all header names + values
MAX_BODY = 64 * 1024  # request bodies are drained, never stored
MAX_CANDIDATES = 16  # secrets looked up per request
MAX_SECRET_LEN = 512
DEFAULT_MAX_CONNECTIONS = 64

_TOKEN_PATH = re.compile(r"^/t/([0-9a-fA-F]{8,64})(?:\.[A-Za-z0-9]{1,5})?(?:/.*)?$")
_SIGV4_CRED = re.compile(r"Credential=([A-Z0-9]{16,128})/")
_DIGITS = re.compile(r"^[0-9]{1,18}$")
_LOCAL_HOSTNAMES = {"localhost", "localhost.", "127.0.0.1", "::1"}

_SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
)


class HeaderLookup(Protocol):
    """The subset of ``email.message.Message`` (or a dict) that we need."""

    def get(self, name: str, default: Any = None, /) -> Any: ...


def candidate_secrets(headers: HeaderLookup, query: str) -> list[str]:
    """Pull every string that *might* be a planted secret out of a request.

    At most :data:`MAX_CANDIDATES` distinct values of up to
    :data:`MAX_SECRET_LEN` characters are returned, so a hostile request
    can't turn one HTTP call into thousands of registry lookups.
    """
    found: list[str] = []
    auth = str(headers.get("Authorization", "") or "")
    scheme, _, value = auth.partition(" ")
    scheme_l = scheme.lower()
    if scheme_l in ("bearer", "token"):
        found.append(value.strip())
    elif scheme_l == "basic":
        try:
            decoded = base64.b64decode(value.strip(), validate=True).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            decoded = ""
        user, sep, pw = decoded.partition(":")
        if sep:
            found.extend([user, pw])
    elif scheme_l.startswith("aws4-"):
        found.extend(_SIGV4_CRED.findall(auth))
    elif auth:
        found.append(auth.strip())
    for header in ("X-API-Key", "Api-Key", "X-Auth-Token"):
        val = headers.get(header)
        if val:
            found.append(str(val).strip())
    # Only the first 64 parameters are considered (parse_qs would raise on more).
    params = parse_qs("&".join(query.split("&")[:64]), keep_blank_values=False) if query else {}
    for name in ("api_key", "apikey", "key", "access_token", "token", "AWSAccessKeyId"):
        found.extend(params.get(name, []))
    for cred in params.get("X-Amz-Credential", []):
        found.append(cred.split("/", 1)[0])
    seen: set[str] = set()
    out: list[str] = []
    for s in found:
        if s and len(s) <= MAX_SECRET_LEN and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= MAX_CANDIDATES:
                break
    return out


def _parse_ip(value: str) -> str | None:
    """Return ``value`` normalised if it is an IP address, else ``None``."""
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError:
        return None


def _host_is_local(host_header: str) -> bool:
    """True if a ``Host`` header names this machine's loopback interface.

    Used to stop DNS-rebinding pages in the operator's browser from reading
    the loopback-only dashboard through an attacker-controlled hostname.
    """
    host = host_header.strip().lower()
    if host.startswith("["):  # [::1]:8088
        host = host[1 : host.find("]")] if "]" in host else host
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    if host in _LOCAL_HOSTNAMES:
        return True
    ip = _parse_ip(host)
    return bool(ip and ipaddress.ip_address(ip).is_loopback)


class TripwireServer(ThreadingHTTPServer):
    """``ThreadingHTTPServer`` that carries the registry, alert sink and limits."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        registry: Registry,
        sink: AlertSink | None = None,
        public_dashboard: bool = False,
        trust_proxy: bool = False,
        throttle: AlertThrottle | None = None,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
    ) -> None:
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(address, TripwireHandler)
        self.registry = registry
        self.sink = sink
        self.public_dashboard = public_dashboard
        self.trust_proxy = trust_proxy
        self.throttle = throttle if throttle is not None else AlertThrottle()
        self._slots = threading.BoundedSemaphore(max_connections)

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        host = host.decode() if isinstance(host, bytes) else str(host)
        if ":" in host:
            host = f"[{host}]"
        return f"http://{host}:{port}"

    def process_request(self, request: Any, client_address: Any) -> None:
        """Refuse (close) new connections once ``max_connections`` are busy."""
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:  # pragma: no cover - thread start failure
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class TripwireHandler(BaseHTTPRequestHandler):
    """Request handler. Looks like a boring web server to the outside world."""

    server: TripwireServer
    server_version = "nginx"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 10  # seconds of socket inactivity before the connection is dropped

    # -- plumbing ----------------------------------------------------------
    def log_message(self, format: str, *args: Any) -> None:
        """Silence default stderr access logging; alerts are our log."""

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Static error responses only: never reflect the request back."""
        self.close_connection = True
        body = f"{code}\n".encode("ascii")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if getattr(self, "command", "") != "HEAD" and code not in (204, 304):
                self.wfile.write(body)
        except OSError:  # client already gone
            pass

    def _client_ip(self) -> str:
        """Source address; with ``trust_proxy`` the right-most X-Forwarded-For entry.

        The right-most entry is the one appended by *our* reverse proxy; anything
        to its left was supplied by the client and can be forged.
        """
        peer = str(self.client_address[0])
        if self.server.trust_proxy:
            fwd = self.headers.get("X-Forwarded-For", "")
            if fwd:
                ip = _parse_ip(fwd.split(",")[-1])
                if ip:
                    return ip
        return peer

    def _is_loopback(self) -> bool:
        ip = _parse_ip(self._client_ip())
        return bool(ip and ipaddress.ip_address(ip).is_loopback)

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra: Iterable[tuple[str, str]] = (),
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in extra:
            self.send_header(k, v)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _check_limits(self) -> bool:
        """Validate size/framing; on failure send an error and return ``False``."""
        if len(self.path) > MAX_PATH:
            self.send_error(414)
            return False
        header_bytes = sum(len(k) + len(v) for k, v in self.headers.items())
        if header_bytes > MAX_HEADER_BYTES:
            self.send_error(431)
            return False
        if self.headers.get("Transfer-Encoding"):
            # We never need a body; refusing chunked framing avoids smuggling games.
            self.send_error(411)
            return False
        lengths = self.headers.get_all("Content-Length") or []
        if len({v.strip() for v in lengths}) > 1 or any(not _DIGITS.match(v.strip()) for v in lengths):
            self.send_error(400)
            return False
        length = int(lengths[0]) if lengths else 0
        if length > MAX_BODY:
            self.send_error(413)
            return False
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 8192))
            if not chunk:
                self.close_connection = True
                break
            remaining -= len(chunk)
        return True

    def _trigger(self, token: Token, detail: str = "") -> Hit | None:
        if not token.active:
            return None
        source = self._client_ip()
        allowed, suppressed = self.server.throttle.allow((token.id, source))
        if not allowed:
            return None
        if suppressed:
            detail = f"{detail} (+{suppressed} similar suppressed)"
        hit = self.server.registry.record_hit(
            token.id,
            source_ip=source,
            user_agent=self.headers.get("User-Agent", ""),
            method=self.command,
            path=self.path,
            detail=detail,
        )
        if self.server.sink:
            token.trigger_count += 1
            try:
                self.server.sink.emit(token, hit)
            except OSError as exc:  # e.g. disk full - the hit is still in SQLite
                sys.stderr.write(f"tripwire: alert delivery failed: {type(exc).__name__}\n")
        return hit

    # -- dispatch ----------------------------------------------------------
    def _handle(self) -> None:
        if not self._check_limits():
            return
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
            if not self.server.public_dashboard and not (
                self._is_loopback() and _host_is_local(self.headers.get("Host", ""))
            ):
                self._send(404, b"not found\n", "text/plain")
                return
            if path == "/api/hits":
                self._send(200, self._hits_json(parts.query), "application/json", _SECURITY_HEADERS)
            else:
                self._send(
                    200,
                    DASHBOARD_HTML.encode("utf-8"),
                    "text/html; charset=utf-8",
                    [("Content-Security-Policy", DASHBOARD_CSP), *_SECURITY_HEADERS],
                )
            return

        self._send(404, b"not found\n", "text/plain")

    def _hits_json(self, query: str) -> bytes:
        try:
            limit = max(1, min(500, int(parse_qs(query).get("limit", ["50"])[0])))
        except ValueError:
            limit = 50
        registry = self.server.registry
        tokens = []
        for t in registry.list_tokens():
            data = t.to_dict()
            data.pop("meta", None)
            tokens.append(data)
        hits = [h.to_dict() for h in registry.hits(limit=limit)]
        return json.dumps({"tokens": tokens, "hits": hits}).encode("utf-8")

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

    def do_OPTIONS(self) -> None:
        self._handle()


def make_server(
    registry: Registry,
    host: str = "127.0.0.1",
    port: int = 8088,
    sink: AlertSink | None = None,
    public_dashboard: bool = False,
    trust_proxy: bool = False,
    throttle: AlertThrottle | None = None,
    max_connections: int = DEFAULT_MAX_CONNECTIONS,
) -> TripwireServer:
    """Create (but don't start) a listener. Use ``port=0`` for an ephemeral port."""
    return TripwireServer(
        (host, port), registry, sink, public_dashboard, trust_proxy, throttle, max_connections
    )


def serve_in_thread(server: TripwireServer) -> threading.Thread:
    """Start ``server.serve_forever`` on a daemon thread (handy for tests and demos)."""
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    thread.start()
    return thread
