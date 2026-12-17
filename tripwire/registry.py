"""SQLite-backed registry of issued tokens and the hits recorded against them."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOKEN_KINDS = ("url", "aws-creds", "api-key", "docx", "xlsx", "file-watch")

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
CREATE INDEX IF NOT EXISTS idx_tokens_secret ON tokens(secret);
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
    """Return a fresh, URL-safe, hard-to-guess token id (16 hex chars)."""
    return secrets.token_hex(8)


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


class Registry:
    """Thread-safe wrapper around the tripwire SQLite database."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.executescript(_SCHEMA)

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
                "INSERT INTO tokens (id, kind, label, created, secret, path, meta) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    token.id,
                    token.kind,
                    token.label,
                    token.created,
                    token.secret,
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
        """Fetch the token that owns a given secret (API key, access key id...)."""
        if not secret:
            return None
        with self._lock:
            row = self._conn.execute("SELECT * FROM tokens WHERE secret = ?", (secret,)).fetchone()
        return _row_to_token(row) if row else None

    def list_tokens(self, include_revoked: bool = False, kind: str | None = None) -> list[Token]:
        """Return tokens, newest first."""
        sql = "SELECT * FROM tokens"
        clauses, args = [], []  # type: List[str], List[Any]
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
        """Store a hit and bump the token's trigger counter."""
        ts = utc_now()
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO hits (token_id, ts, source_ip, user_agent, method, path, detail) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (token_id, ts, source_ip[:64], user_agent[:512], method[:16], path[:1024], detail[:1024]),
            )
            self._conn.execute(
                "UPDATE tokens SET trigger_count = trigger_count + 1 WHERE id = ?", (token_id,)
            )
            hit_id = int(cur.lastrowid or 0)
        return Hit(
            hit_id, token_id, ts, source_ip[:64], user_agent[:512], method[:16], path[:1024], detail[:1024]
        )

    def hits(self, limit: int = 50, token_id: str | None = None) -> list[Hit]:
        """Return the most recent hits, newest first."""
        if token_id:
            sql, args = "SELECT * FROM hits WHERE token_id = ? ORDER BY id DESC LIMIT ?", (token_id, limit)
        else:
            sql, args = "SELECT * FROM hits ORDER BY id DESC LIMIT ?", (limit,)  # type: ignore[assignment]
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [Hit(**dict(r)) for r in rows]


def _row_to_token(row: sqlite3.Row) -> Token:
    data = dict(row)
    data["meta"] = json.loads(data.get("meta") or "{}")
    data["active"] = bool(data["active"])
    return Token(**data)
