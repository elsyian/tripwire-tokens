"""SQLite-backed registry of issued tokens and the hits recorded against them.

Every query is parameterised; no SQL is ever built from caller-supplied
values. Planted secrets are looked up by their SHA-256 digest and then
confirmed with :func:`hmac.compare_digest`, so lookup timing reveals nothing
about how close a guess was. Hit fields come from untrusted clients and are
passed through :func:`tripwire.sanitize.clean_text` before they are stored.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tripwire.sanitize import clean_text

TOKEN_KINDS = ("url", "aws-creds", "api-key", "docx", "xlsx", "file-watch")

# Maximum stored length of each hit field (characters).
FIELD_LIMITS = {"source_ip": 64, "user_agent": 512, "method": 16, "path": 1024, "detail": 1024}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tokens (
    id            TEXT PRIMARY KEY,
    kind          TEXT NOT NULL,
    label         TEXT NOT NULL,
    created       TEXT NOT NULL,
    secret        TEXT NOT NULL DEFAULT '',
    path          TEXT NOT NULL DEFAULT '',
    meta          TEXT NOT NULL DEFAULT '{}',
    trigger_count INTEGER NOT NULL DEFAULT 0,
    active        INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS hits (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    token_id   TEXT NOT NULL REFERENCES tokens(id),
    ts         TEXT NOT NULL,
    source_ip  TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    method     TEXT NOT NULL DEFAULT '',
    path       TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_hits_token ON hits(token_id);
"""


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string with second precision."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def new_token_id() -> str:
    """Return a fresh, URL-safe, hard-to-guess token id (16 hex chars, 64 bits)."""
    return secrets.token_hex(8)


def secret_digest(secret: str) -> str:
    """Return the lookup key stored for a planted secret."""
    return hashlib.sha256(secret.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass
class Token:
    """A single issued decoy."""

    id: str
    kind: str
    label: str
    created: str
    secret: str = ""
    path: str = ""
    meta: dict[str, Any] = field(default_factory=dict)
    trigger_count: int = 0
    active: bool = True

    def to_dict(self, include_secret: bool = False) -> dict[str, Any]:
        """Serialise to a dict; the secret is masked unless asked for."""
        data = asdict(self)
        if not include_secret and self.secret:
            data["secret"] = mask(self.secret)
        return data


@dataclass
class Hit:
    """A recorded interaction with a token."""

    id: int
    token_id: str
    ts: str
    source_ip: str
    user_agent: str
    method: str
    path: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def mask(secret: str, keep: int = 4) -> str:
    """Mask all but the first ``keep`` characters of a secret."""
    if len(secret) <= keep:
        return "*" * len(secret)
    return secret[:keep] + "*" * min(12, len(secret) - keep)


def _create_private(path: str) -> None:
    """Create ``path`` with owner-only permissions if it doesn't exist yet.

    The registry holds every planted secret, so it should not be world-readable.
    (On Windows the mode is advisory; NTFS ACLs inherit from the folder.)
    """
    if path == ":memory:" or os.path.exists(path):
        return
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
    os.close(fd)


class Registry:
    """Thread-safe wrapper around the tripwire SQLite database."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        _create_private(self.db_path)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.executescript(_SCHEMA)
            self._migrate()

    def _migrate(self) -> None:
        """Bring databases created by older versions up to the current schema."""
        cols = {row["name"] for row in self._conn.execute("PRAGMA table_info(tokens)")}
        if "secret_hash" not in cols:
            self._conn.execute("ALTER TABLE tokens ADD COLUMN secret_hash TEXT NOT NULL DEFAULT ''")
            rows = self._conn.execute("SELECT id, secret FROM tokens WHERE secret != ''").fetchall()
            for row in rows:
                self._conn.execute(
                    "UPDATE tokens SET secret_hash = ? WHERE id = ?",
                    (secret_digest(row["secret"]), row["id"]),
                )
        self._conn.execute("DROP INDEX IF EXISTS idx_tokens_secret")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_tokens_secret_hash ON tokens(secret_hash)")

    # -- lifecycle -------------------------------------------------------
    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Registry:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- tokens ----------------------------------------------------------
    def create_token(
        self,
        kind: str,
        label: str,
        secret: str = "",
        path: str = "",
        meta: dict[str, Any] | None = None,
        token_id: str | None = None,
    ) -> Token:
        """Insert and return a new token."""
        if kind not in TOKEN_KINDS:
            raise ValueError(f"unknown token kind {kind!r}; expected one of {TOKEN_KINDS}")
        token = Token(
            id=token_id or new_token_id(),
            kind=kind,
            label=label,
            created=utc_now(),
            secret=secret,
            path=path,
            meta=dict(meta or {}),
        )
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO tokens (id, kind, label, created, secret, secret_hash, path, meta) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    token.id,
                    token.kind,
                    token.label,
                    token.created,
                    token.secret,
                    secret_digest(secret) if secret else "",
                    token.path,
                    json.dumps(token.meta),
                ),
            )
        return token

    def get(self, token_id: str) -> Token | None:
        """Fetch a token by id (or ``None``)."""
        with self._lock:
            row = self._conn.execute("SELECT * FROM tokens WHERE id = ?", (token_id,)).fetchone()
        return _row_to_token(row) if row else None

    def find_by_secret(self, secret: str) -> Token | None:
        """Fetch the token that owns a given secret (API key, access key id...).

        The lookup is by digest and the final check uses a constant-time
        comparison, so response timing can't be used to guess a key piecewise.
        """
        if not secret:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tokens WHERE secret_hash = ?", (secret_digest(secret),)
            ).fetchone()
        if row is None:
            return None
        token = _row_to_token(row)
        if not hmac.compare_digest(token.secret.encode("utf-8"), secret.encode("utf-8", "surrogatepass")):
            return None  # pragma: no cover - would need a SHA-256 collision
        return token

    def list_tokens(self, include_revoked: bool = False, kind: str | None = None) -> list[Token]:
        """Return tokens, newest first."""
        sql = "SELECT * FROM tokens"
        clauses: list[str] = []
        args: list[Any] = []
        if not include_revoked:
            clauses.append("active = 1")
        if kind:
            clauses.append("kind = ?")
            args.append(kind)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created DESC, rowid DESC"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [_row_to_token(r) for r in rows]

    def update_meta(self, token_id: str, meta: dict[str, Any]) -> None:
        """Replace a token's metadata blob."""
        with self._lock, self._conn:
            self._conn.execute("UPDATE tokens SET meta = ? WHERE id = ?", (json.dumps(meta), token_id))

    def set_location(self, token_id: str, path: str, meta: dict[str, Any]) -> None:
        """Record where a token was planted, together with its metadata."""
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE tokens SET path = ?, meta = ? WHERE id = ?", (path, json.dumps(meta), token_id)
            )

    def revoke(self, token_id: str) -> bool:
        """Deactivate a token. Returns ``True`` if a token was changed."""
        with self._lock, self._conn:
            cur = self._conn.execute("UPDATE tokens SET active = 0 WHERE id = ? AND active = 1", (token_id,))
        return cur.rowcount > 0

    # -- hits ------------------------------------------------------------
    def record_hit(
        self,
        token_id: str,
        source_ip: str = "",
        user_agent: str = "",
        method: str = "",
        path: str = "",
        detail: str = "",
    ) -> Hit:
        """Store a hit and bump the token's trigger counter.

        All free-text fields are sanitised and length-capped here, the single
        choke point every alert path goes through.
        """
        ts = utc_now()
        fields = {
            "source_ip": clean_text(source_ip, FIELD_LIMITS["source_ip"]),
            "user_agent": clean_text(user_agent, FIELD_LIMITS["user_agent"]),
            "method": clean_text(method, FIELD_LIMITS["method"]),
            "path": clean_text(path, FIELD_LIMITS["path"]),
            "detail": clean_text(detail, FIELD_LIMITS["detail"]),
        }
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO hits (token_id, ts, source_ip, user_agent, method, path, detail) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    token_id,
                    ts,
                    fields["source_ip"],
                    fields["user_agent"],
                    fields["method"],
                    fields["path"],
                    fields["detail"],
                ),
            )
            self._conn.execute(
                "UPDATE tokens SET trigger_count = trigger_count + 1 WHERE id = ?", (token_id,)
            )
            hit_id = int(cur.lastrowid or 0)
        return Hit(hit_id, token_id, ts, **fields)

    def hits(self, limit: int = 50, token_id: str | None = None) -> list[Hit]:
        """Return the most recent hits, newest first (``limit`` is clamped to >= 1)."""
        limit = max(1, int(limit))
        sql = "SELECT id, token_id, ts, source_ip, user_agent, method, path, detail FROM hits"
        args: tuple[Any, ...] = (limit,)
        if token_id:
            sql += " WHERE token_id = ?"
            args = (token_id, limit)
        sql += " ORDER BY id DESC LIMIT ?"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [Hit(**dict(r)) for r in rows]


def _row_to_token(row: sqlite3.Row) -> Token:
    data = dict(row)
    data.pop("secret_hash", None)
    data["meta"] = json.loads(data.get("meta") or "{}")
    data["active"] = bool(data["active"])
    return Token(**data)
