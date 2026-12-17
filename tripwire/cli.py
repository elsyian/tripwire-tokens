"""Command-line interface: ``tripwire make|listen|watch|list|hits|revoke``."""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from collections.abc import Sequence

from tripwire import __version__
from tripwire.alerts import SYSLOG_FACILITIES, SYSLOG_SEVERITIES, AlertSink, SyslogSender, redact_url
from tripwire.generators import DEFAULT_BASE_URL, GENERATORS, make_file_watch
from tripwire.listener import make_server
from tripwire.ratelimit import AlertThrottle
from tripwire.registry import TOKEN_KINDS, Registry
from tripwire.sanitize import clean_text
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
    # Cells can hold attacker-supplied text (paths, details): make it inert.
    rows = [[clean_text(c) for c in row] for row in rows]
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


def _display_path(path: str) -> str:
    """Show a planted path relative to the current directory when it lives below it."""
    if not path:
        return path
    try:
        rel = os.path.relpath(path)
    except ValueError:  # different drive on Windows
        return path
    return path if rel.startswith("..") else rel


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
    sink = _make_sink(args)
    throttle = AlertThrottle(burst=args.alert_burst, window=args.alert_window)
    reg = Registry(args.db)
    try:
        server = make_server(
            reg,
            args.host,
            args.port,
            sink,
            public_dashboard=args.public_dashboard,
            trust_proxy=args.trust_proxy,
            throttle=throttle,
        )
    except OSError:
        reg.close()
        raise
    print(f"[*] tripwire listener on {server.url}  (dashboard: {server.url}/dashboard)")
    _describe_sinks(args)
    print("[*] Ctrl+C to stop")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\n[*] shutting down")
    finally:
        server.server_close()
        sink.flush(timeout=5)
        reg.close()
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    with Registry(args.db) as reg:
        sink = _make_sink(args)
        watcher = Watcher(reg, sink)
        tokens = watcher.watched_tokens()
        print(f"[*] watching {len(tokens)} decoy file(s), polling every {args.interval}s")
        for t in tokens:
            print(f"    {t.id}  {t.path}")
        _describe_sinks(args)
        try:
            watcher.run(interval=args.interval, iterations=args.iterations)
        except KeyboardInterrupt:
            print("\n[*] stopped")
        finally:
            sink.flush(timeout=5)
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
            _shorten_left(_display_path(t.path) or t.meta.get("endpoint", "-"), 40),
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


def _make_sink(args: argparse.Namespace) -> AlertSink:
    syslog = None
    if args.syslog:
        syslog = SyslogSender(args.syslog, facility=args.syslog_facility, severity=args.syslog_severity)
    return AlertSink(log_path=args.log, webhook=args.webhook, slack_webhook=args.slack_webhook, syslog=syslog)


def _describe_sinks(args: argparse.Namespace) -> None:
    # Webhook URLs usually embed a secret token, so only the host is shown.
    if args.webhook:
        print(f"[*] webhook alerts -> {redact_url(args.webhook)}")
    if args.slack_webhook:
        print(f"[*] slack-style alerts -> {redact_url(args.slack_webhook)}")
    if args.syslog:
        print(f"[*] syslog (RFC 5424/UDP) -> {args.syslog}")
    print(f"[*] alert log -> {args.log}" if args.log else "[*] alert log disabled")


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return number


def _positive_float(value: str) -> float:
    number = float(value)
    if not number > 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return number


# -- parser -----------------------------------------------------------------
def _add_alert_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--log", default="tripwire-alerts.jsonl", help="JSON-lines alert log (default: %(default)s)"
    )
    p.add_argument("--no-log", dest="log", action="store_const", const=None, help="don't write an alert log")
    p.add_argument("--webhook", metavar="URL", help="POST JSON alerts to this http(s) URL (off by default)")
    p.add_argument(
        "--slack-webhook", metavar="URL", help="Slack/Mattermost-compatible incoming webhook (off by default)"
    )
    p.add_argument("--syslog", metavar="HOST[:PORT]", help="send RFC 5424 syslog over UDP (default port 514)")
    p.add_argument(
        "--syslog-facility",
        metavar="NAME",
        default="local0",
        choices=sorted(SYSLOG_FACILITIES),
        help="user, daemon, auth, authpriv or local0-local7 (default: %(default)s)",
    )
    p.add_argument(
        "--syslog-severity",
        metavar="LEVEL",
        default="warning",
        choices=sorted(SYSLOG_SEVERITIES, key=SYSLOG_SEVERITIES.__getitem__),
        help="emerg, alert, crit, err, warning, notice or info (default: %(default)s)",
    )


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
    p.add_argument("--host", default="127.0.0.1", help="address to bind (default: %(default)s)")
    p.add_argument("--port", type=int, default=8088, help="TCP port (default: %(default)s)")
    _add_alert_args(p)
    p.add_argument(
        "--alert-burst",
        type=_positive_int,
        metavar="N",
        default=5,
        help="max alerts per token+source IP per window; extra hits are counted, not stored (default: 5)",
    )
    p.add_argument(
        "--alert-window",
        metavar="SECONDS",
        type=_positive_float,
        default=60.0,
        help="throttle window in seconds (default: 60)",
    )
    p.add_argument(
        "--public-dashboard",
        action="store_true",
        help="serve /dashboard to non-loopback clients too (not recommended)",
    )
    p.add_argument(
        "--trust-proxy",
        action="store_true",
        help="behind ONE reverse proxy: take the source IP from the last X-Forwarded-For entry",
    )
    p.set_defaults(func=cmd_listen)

    p = sub.add_parser("watch", help="poll planted decoy files for access/modification")
    p.add_argument("--interval", type=float, default=2.0, help="seconds between polls")
    p.add_argument("--iterations", type=_positive_int, help="stop after N polls (default: run forever)")
    _add_alert_args(p)
    p.set_defaults(func=cmd_watch)

    p = sub.add_parser("list", help="list tokens")
    p.add_argument("--all", action="store_true", help="include revoked tokens")
    p.add_argument("--type", choices=TOKEN_KINDS, help="filter by token type")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("hits", help="show recorded hits")
    p.add_argument("--token", help="only hits for this token id")
    p.add_argument("--limit", type=_positive_int, default=25)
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
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
