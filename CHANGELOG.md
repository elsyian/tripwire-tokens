# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-17

### Added

- **Syslog sink**: `--syslog HOST[:PORT]` sends RFC 5424 messages over UDP with
  structured data (`tripwire@32473`), configurable facility and severity.
- **Slack-compatible webhook sink**: `--slack-webhook URL` (also works with
  Mattermost / Rocket.Chat incoming webhooks); markup in attacker-supplied text
  is escaped so it can't trigger `@channel` mentions or links.
- **Alert throttling** per (token, source IP): `--alert-burst` / `--alert-window`
  (default 5 alerts per 60 s); suppressed hits are counted and reported on the
  next alert instead of flooding the log and database.
- **Docker image**: non-root `python:3.12-slim` image with a `HEALTHCHECK` and a
  `/data` volume.
- `FORCE_COLOR` / `NO_COLOR` support; `tripwire list` shows planted paths
  relative to the current directory.
- Tooling: ruff (lint + format), mypy, coverage with a CI threshold, package and
  Docker builds in CI, tag-driven release workflow with PyPI trusted publishing,
  Dependabot, issue forms, `SECURITY.md`, PEP 561 `py.typed` marker.
- Write-up: [docs/WRITEUP.md](docs/WRITEUP.md).

### Changed

- **Python 3.10 or newer is now required.**
- Network alert delivery runs on a single worker with a bounded queue instead of
  one thread per alert; `listen` and `watch` flush it on exit.
- Webhook URLs must be `http(s)://` and are printed redacted (scheme and host only).
- The dashboard's Content-Security-Policy allows its inline script and style by
  SHA-256 hash instead of `'unsafe-inline'`, and adds `frame-ancestors 'none'`.

### Security

- Listener: caps on request target (8 KiB), headers (16 KiB) and body (64 KiB);
  chunked bodies and invalid or conflicting `Content-Length` are refused and the
  connection closed; 10 s socket timeout; bounded concurrent connections; static
  error pages that never reflect the request.
- Every stored and logged hit field is sanitised: control characters, ANSI
  escapes, C1 and Unicode bidi controls are escaped (no log injection or
  terminal repainting via user agents or paths).
- Planted secrets are matched by SHA-256 digest plus `hmac.compare_digest`;
  existing databases are migrated automatically.
- `--trust-proxy` now uses the right-most `X-Forwarded-For` entry (the one added
  by your proxy), validates it as an IP address, and applies it to the dashboard
  loopback check. Previously a reverse proxy on the same host made every client
  look like loopback, exposing the dashboard.
- Dashboard and `/api/hits` reject non-loopback `Host` headers (DNS rebinding).
- New registry databases and alert logs are created with owner-only permissions.

### Fixed

- A request with more than 64 query parameters caused an unhandled error.
- The watcher stopped polling entirely if a decoy vanished between `stat` and
  hashing or became unreadable; a re-created decoy is now reported as such.
- `hits --limit` accepted negative values (meaning "unlimited" to SQLite).

## [0.3.0] - 2026-12-17

Initial release.

### Added

- Token types: URL beacons (`.html`, `.url`, `.md` wrappers), fake AWS
  credentials, fake API keys in a `.env`, `.docx` / `.xlsx` documents with an
  external image, and watched decoy files.
- HTTP listener recognising beacon URLs and planted secrets (bearer, `X-API-Key`,
  basic auth, SigV4, query parameters), with decoy `/api/v1` and `/aws` endpoints.
- Polling file watcher (atime, mtime, size, SHA-256).
- Console, JSON-lines and webhook alerts; loopback-only live dashboard.
- `tripwire` CLI: `make`, `listen`, `watch`, `list`, `hits`, `revoke`.

[Unreleased]: https://github.com/elsyian/tripwire-tokens/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/elsyian/tripwire-tokens/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/elsyian/tripwire-tokens/releases/tag/v0.3.0
