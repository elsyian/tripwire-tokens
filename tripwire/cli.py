"""Command-line interface: ``tripwire make|listen|watch|list|hits|revoke``."""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from collections.abc import Sequence

from tripwire import __version__
from tripwire.alerts import AlertSink
from tripwire.generators import DEFAULT_BASE_URL, GENERATORS, make_file_watch
from tripwire.listener import make_server
from tripwire.registry import Registry
from tripwire.watcher import Watcher

DEFAULT_DB = os.environ.get("TRIPWIRE_DB", "tripwire.db")
DEFAULT_BASE = os.environ.get("TRIPWIRE_BASE_URL", DEFAULT_BASE_URL)


def _configure_stdio() -> None:
    """Make output robust on legacy Windows code pages (never crash on a glyph)."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            with contextlib.suppress(ValueError, OSError):
                reconfigure(errors="replace")


def _table(rows: list[list[str]], headers: list[str]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        widths = [max(w, len(c)) for w, c in zip(widths, row, strict=True)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [fmt.format(*headers), fmt.format(*["-" * w for w in widths])]
    lines += [fmt.format(*row) for row in rows]
    return "\n".join(line.rstrip() for line in lines)


def _shorten(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def _shorten_left(text: str, width: int) -> str:
    """Trim from the left - the interesting part of a path is its tail."""
    return text if len(text) <= width else "..." + text[-(width - 3) :]


# -- commands ---------------------------------------------------------------
def cmd_make(args: argparse.Namespace) -> int:
    with Registry(args.db) as reg:
        if args.type == "file-watch":
            if not args.output:
                print("error: file-watch needs the decoy file path via -o/--output", file=sys.stderr)
                return 2
            made = make_file_watch(reg, args.label, args.output)
        else:
            kwargs = {}
            if args.type in ("docx", "xlsx"):
                if not args.output:
                    print(f"error: {args.type} tokens need -o/--output", file=sys.stderr)
                    return 2
                if args.title:
                    kwargs["title"] = args.title
            made = GENERATORS[args.type](
                reg, args.label, base_url=args.base_url, output=args.output, **kwargs
            )
    print(f'[+] created {made.token.kind} token {made.token.id}  label="{made.token.label}"')
    for path in made.files:
        print(f"    wrote  {path}")
    for note in made.notes:
        print(f"    {note}")
    return 0


def cmd_listen(args: argparse.Namespace) -> int:
    reg = Registry(args.db)
    sink = AlertSink(log_path=args.log, webhook=args.webhook)
    server = make_server(
        reg, args.host, args.port, sink, public_dashboard=args.public_dashboard, trust_proxy=args.trust_proxy
    )
    print(f"[*] tripwire listener on {server.url}  (dashboard: {server.url}/dashboard)")
    if args.webhook:
        print(f"[*] webhook alerts -> {args.webhook}")
    print(f"[*] alert log -> {args.log}" if args.log else "[*] alert log disabled")
    print("[*] Ctrl+C to stop")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\n[*] shutting down")
    finally:
        server.server_close()
        reg.close()
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    with Registry(args.db) as reg:
        watcher = Watcher(reg, AlertSink(log_path=args.log, webhook=args.webhook))
        tokens = watcher.watched_tokens()
        print(f"[*] watching {len(tokens)} decoy file(s), polling every {args.interval}s")
        for t in tokens:
            print(f"    {t.id}  {t.path}")
        try:
            watcher.run(interval=args.interval, iterations=args.iterations)
        except KeyboardInterrupt:
            print("\n[*] stopped")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    with Registry(args.db) as reg:
        tokens = reg.list_tokens(include_revoked=args.all, kind=args.type)
    if not tokens:
        print("no tokens yet - create one with `tripwire make url --label demo`")
        return 0
    rows = [
        [
            t.id,
            t.kind,
            _shorten(t.label, 28),
            str(t.trigger_count),
            "yes" if t.active else "revoked",
            t.created[:19].replace("T", " "),
            _shorten_left(t.path or t.meta.get("endpoint", "-"), 40),
        ]
        for t in tokens
    ]
    print(_table(rows, ["ID", "TYPE", "LABEL", "HITS", "ACTIVE", "CREATED (UTC)", "PLANTED AT"]))
    return 0


def cmd_hits(args: argparse.Namespace) -> int:
    with Registry(args.db) as reg:
        hits = reg.hits(limit=args.limit, token_id=args.token)
        labels = {t.id: t.label for t in reg.list_tokens(include_revoked=True)}
    if not hits:
        print("no hits recorded - quiet is good")
        return 0
    rows = [
        [
            h.ts[:19].replace("T", " "),
            h.token_id,
            _shorten(labels.get(h.token_id, "?"), 22),
            h.source_ip,
            h.method,
            _shorten(h.detail or h.path, 44),
        ]
        for h in hits
    ]
    print(_table(rows, ["TIME (UTC)", "TOKEN", "LABEL", "SOURCE", "METHOD", "DETAIL"]))
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    with Registry(args.db) as reg:
        if reg.revoke(args.id):
            print(f"[+] revoked {args.id} - it will no longer raise alerts")
            return 0
    print(f"error: no active token with id {args.id}", file=sys.stderr)
    return 1


# -- parser -----------------------------------------------------------------
def _add_log_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--log", default="tripwire-alerts.jsonl", help="JSON-lines alert log (default: %(default)s)"
    )
    p.add_argument("--no-log", dest="log", action="store_const", const=None, help="don't write an alert log")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tripwire",
        description=(
            "Self-hosted honeytokens: plant decoys on systems you own, get alerted when they're touched."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--db", default=DEFAULT_DB, help="token registry (default: %(default)s, env TRIPWIRE_DB)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("make", help="create a new token / decoy")
    p.add_argument("type", choices=sorted([*GENERATORS, "file-watch"]))
    p.add_argument("--label", required=True, help="where/why you planted it, e.g. 'finance share'")
    p.add_argument("-o", "--output", help="decoy file to write (file-watch: existing file to watch)")
    p.add_argument(
        "--base-url",
        default=DEFAULT_BASE,
        help="listener URL embedded in decoys (default: %(default)s, env TRIPWIRE_BASE_URL)",
    )
    p.add_argument("--title", help="document title for docx/xlsx decoys")
    p.set_defaults(func=cmd_make)

    p = sub.add_parser("listen", help="run the HTTP listener + dashboard")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8088)
    p.add_argument("--webhook", help="POST JSON alerts to this URL (off by default)")
    _add_log_args(p)
    p.add_argument(
        "--public-dashboard",
        action="store_true",
        help="serve /dashboard to non-loopback clients too (not recommended)",
    )
    p.add_argument("--trust-proxy", action="store_true", help="take the source IP from X-Forwarded-For")
    p.set_defaults(func=cmd_listen)

    p = sub.add_parser("watch", help="poll planted decoy files for access/modification")
    p.add_argument("--interval", type=float, default=2.0, help="seconds between polls")
    p.add_argument("--iterations", type=int, help="stop after N polls (default: run forever)")
    p.add_argument("--webhook", help="POST JSON alerts to this URL (off by default)")
    _add_log_args(p)
    p.set_defaults(func=cmd_watch)

    p = sub.add_parser("list", help="list tokens")
    p.add_argument("--all", action="store_true", help="include revoked tokens")
    p.add_argument("--type", help="filter by token type")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("hits", help="show recorded hits")
    p.add_argument("--token", help="only hits for this token id")
    p.add_argument("--limit", type=int, default=25)
    p.set_defaults(func=cmd_hits)

    p = sub.add_parser("revoke", help="deactivate a token")
    p.add_argument("id")
    p.set_defaults(func=cmd_revoke)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the ``tripwire`` console script."""
    _configure_stdio()
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
