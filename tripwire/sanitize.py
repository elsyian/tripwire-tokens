"""Neutralise attacker-controlled text before it is stored, logged or displayed.

Everything a client sends (paths, user agents, forwarded IPs...) ends up in
the SQLite registry, the JSONL log, the console, syslog and chat messages. A
crafted value could otherwise forge extra log lines (CR/LF), repaint the
operator's terminal (ANSI escape sequences) or visually reorder text (Unicode
bidi controls). :func:`clean_text` keeps the evidence but makes it inert: every
such character is replaced by a visible ``\\xNN`` / ``\\uNNNN`` escape.
"""

from __future__ import annotations

import unicodedata

# Unicode "format" characters that can reorder or hide text (Trojan Source).
_BIDI_AND_INVISIBLE = {
    "​",
    "‌",
    "‍",
    "‎",
    "‏",
    "‪",
    "‫",
    "‬",
    "‭",
    "‮",
    "⁦",
    "⁧",
    "⁨",
    "⁩",
    "﻿",
}


def _escape(ch: str) -> str:
    code = ord(ch)
    return f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}"


def clean_text(value: object, limit: int | None = None) -> str:
    """Return ``value`` as a single printable line, truncated to ``limit`` chars.

    Control characters (C0, DEL, C1), line/paragraph separators and bidi or
    zero-width format characters are escaped rather than dropped, so an
    analyst can still see that something odd was sent.
    """
    text = "" if value is None else str(value)
    out = []
    for ch in text:
        if ch in _BIDI_AND_INVISIBLE or unicodedata.category(ch) in ("Cc", "Zl", "Zp"):
            out.append(_escape(ch))
        else:
            out.append(ch)
    result = "".join(out)
    if limit is not None and len(result) > limit:
        result = result[:limit]
    return result
