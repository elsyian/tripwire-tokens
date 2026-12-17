# tripwire-tokens

**Leave bait on your own network. Know the moment someone takes it.**

[![CI](https://github.com/elsyian/tripwire-tokens/actions/workflows/ci.yml/badge.svg)](https://github.com/elsyian/tripwire-tokens/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
![type checked: mypy](https://img.shields.io/badge/type%20checked-mypy-blue)
![coverage ≥ 90%](https://img.shields.io/badge/coverage-%E2%89%A5%2090%25-brightgreen)

`tripwire` is a small, self-hosted honeytoken toolkit. You generate decoys (a
link nobody should click, an AWS credentials file nobody should use, a
"Salary Review" document nobody should open), plant them where an intruder
would go looking, and run a tiny listener that alerts you when one is touched.
Everything runs locally: no SaaS, no accounts, no third-party callbacks, and
no runtime dependencies beyond the Python standard library.

![Terminal screenshot of examples/demo.py: five decoys are planted, an intruder trips each one, and five red ALERT lines are printed, followed by the token list, the hit table and a JSON alert event](docs/img/demo.svg)

> **Defensive use only.** Plant tokens on systems, shares and repositories that
> you own or are explicitly authorised to protect. tripwire only *records request
> metadata* (time, source IP, user agent, path); it never runs anything against,
> or collects data from, whoever triggers a token.

**Read the write-up:** [Cheap tripwires: honeytokens for small networks](docs/WRITEUP.md)

---

## Contents

- [Why I built this](#why-i-built-this)
- [Features](#features)
- [Install](#install)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Architecture](#architecture)
- [Token types](#token-types)
- [Security of tripwire itself](#security-of-tripwire-itself)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Releasing](#releasing)
- [Security](#security)
- [Licence](#licence)

## Why I built this

The question I keep coming back to is *assume breach*: if someone were already
inside a network, how quickly would anyone know? Deception is one of the
cheapest answers I know of. A decoy has no legitimate use, so any interaction
with it is a high-signal alert with almost no false positives.

Hosted canary services do this very well, but I wanted to understand how the
pieces actually work (Office external relationships, SigV4 headers, atime
semantics, what a listener exposed to hostile clients needs to defend against)
by building a minimal version myself. This is that: a learning project that
I've tried to keep tidy, tested and honest about its limits.

## Features

- **Six token types**: URL beacons (`.html`, `.url`, `.md` wrappers), fake AWS
  credentials, fake API keys in a `.env`, `.docx` and `.xlsx` documents that
  phone home, and watched decoy files.
- **One listener** (`ThreadingHTTPServer`) that recognises beacon URLs *and*
  planted secrets wherever they turn up: bearer tokens, `X-API-Key`, basic auth,
  SigV4 `Credential=`, `X-Amz-Credential` and common query parameters.
- **File watcher** that polls decoys for access / modification / deletion
  (atime, mtime, size and SHA-256) without tripping over its own reads.
- **Alert sinks**: coloured console, JSON-lines log, JSON webhook,
  Slack-compatible webhook and RFC 5424 syslog over UDP. Network sinks are off
  unless you configure them and deliver from a bounded background queue.
- **Flood control**: alerts are throttled per token and source IP; suppressed
  hits are counted and reported on the next alert.
- **Live dashboard** at `/dashboard`: one self-contained page, loopback-only by
  default, attacker-controlled strings rendered with `textContent` under a
  hash-based CSP.
- **Quiet by design**: unknown, revoked and valid token URLs return the same
  1x1 GIF; the server announces itself as plain `nginx`; error pages never
  echo the request.
- **Docker image** (non-root, healthcheck, data volume).
- SQLite registry, zero runtime dependencies, Python 3.10+, 89 unit tests, CI on
  Linux and Windows.

## Install

From source (not yet published on PyPI; releases will use the name `tripwire-tokens`):

```bash
git clone https://github.com/elsyian/tripwire-tokens.git
cd tripwire-tokens
python -m pip install .        # or just use `python -m tripwire ...` from the repo
tripwire --version
```

### Docker

```bash
docker build -t tripwire-tokens .

# listener on :8088, registry + alert log in the "tripwire-data" volume
docker run -d --name tripwire -p 8088:8088 -v tripwire-data:/data tripwire-tokens

# create decoys with the same image and volume
docker run --rm -v tripwire-data:/data tripwire-tokens \
  make url --label "IT wiki" --base-url http://canary.internal:8088 -o /data/decoys/wiki.html

# review
docker exec tripwire tripwire hits
docker logs -f tripwire           # console alerts
```

The image runs as an unprivileged user (uid 10001), listens on `0.0.0.0:8088`
inside the container, keeps state in `/data` and has a `HEALTHCHECK` against
`/healthz`. Inside a container, requests from the host arrive from the Docker
bridge rather than loopback, so `/dashboard` is refused by default: use
`docker exec tripwire tripwire list|hits`, or add `--public-dashboard` and
publish the port only on `127.0.0.1` (`-p 127.0.0.1:8088:8088`) if the decoys
don't need to reach it from other machines.

## Quick start

```bash
# 1. plant a few decoys (the URL baked into them should point at your listener)
tripwire make url       --label "IT wiki - VPN notes"  -o decoys/vpn-notes.html
tripwire make aws-creds --label "jump box ~/.aws"      -o decoys/credentials
tripwire make api-key   --label "billing service .env" -o decoys/.env
tripwire make docx      --label "HR share" --title "Salary Review 2027" -o "decoys/Salary Review 2027.docx"
tripwire make file-watch --label "KeePass decoy"       -o decoys/passwords.kdbx   # an existing file

# 2. start the listener + dashboard (127.0.0.1:8088 by default)
tripwire listen

# 3. in another terminal, watch the planted files
tripwire watch --interval 5

# 4. review
tripwire list
tripwire hits
tripwire revoke <token-id>
```

Use `--base-url http://canary.internal:8088` when making tokens so the decoys
point at wherever your listener is reachable from, and `--db` / `TRIPWIRE_DB`
to keep the registry somewhere sensible.

### 2-minute demo

`examples/demo.py` does the whole loop on `127.0.0.1` inside a temporary
folder: plants five decoys, plays the intruder, then prints the alerts, `list`,
`hits` and an alert event. It stops the listener and deletes everything when
finished. The temporary folder is printed as `$TMP`.

```bash
python examples/demo.py
```

Abridged real output (Windows 11; random ids, keys and ports differ per run):

```text
=== 2. an 'intruder' pokes around ===
[ALERT] url token 'IT wiki - VPN notes' (9860d8a7357e0568) triggered
  2026-12-17T23:10:30+00:00  from 127.0.0.1  GET /t/9860d8a7357e0568
  beacon fetched  ua: Mozilla/5.0 (Windows NT 10.0) Edge/131
[ALERT] api-key token 'billing service .env' (5629672be8d233a8) triggered
  2026-12-17T23:10:30+00:00  from 127.0.0.1  GET /api/v1/invoices
  api-key presented to /api/v1/invoices  ua: python-requests/2.32
[ALERT] aws-creds token 'jump box ~/.aws' (5f7d07747c5e2291) triggered
  2026-12-17T23:10:30+00:00  from 127.0.0.1  GET /aws/
  aws-creds presented to /aws/  ua: aws-cli/2.17.0
[ALERT] docx token 'HR share' (b983c465d41ccf36) triggered
  2026-12-17T23:10:30+00:00  from 127.0.0.1  GET /t/b983c465d41ccf36.gif
  beacon fetched  ua: Microsoft Office Word 2016
[ALERT] file-watch token 'KeePass decoy' (1d0d1cd7fd5beb5f) triggered
  2026-12-17T23:10:30+00:00  from local  FILE $TMP\decoys\passwords.kdbx
  modified (size 256 -> 262)  ua: tripwire-watch

=== 4. tripwire hits ===
TIME (UTC)           TOKEN             LABEL                 SOURCE     METHOD  DETAIL
-------------------  ----------------  --------------------  ---------  ------  -------------------------------------
2026-12-17 23:10:30  1d0d1cd7fd5beb5f  KeePass decoy         local      FILE    modified (size 256 -> 262)
2026-12-17 23:10:30  b983c465d41ccf36  HR share              127.0.0.1  GET     beacon fetched
2026-12-17 23:10:30  5f7d07747c5e2291  jump box ~/.aws       127.0.0.1  GET     aws-creds presented to /aws/
2026-12-17 23:10:30  5629672be8d233a8  billing service .env  127.0.0.1  GET     api-key presented to /api/v1/invoices
2026-12-17 23:10:30  9860d8a7357e0568  IT wiki - VPN notes   127.0.0.1  GET     beacon fetched
```

(The keys are random strings in the right *shape*. They are not, and never
were, valid anywhere.)

## Usage

### Alert sinks

Console output and the JSON-lines log (`tripwire-alerts.jsonl`, created
owner-only) are on by default. Everything else is opt-in and works with both
`listen` and `watch`:

```bash
tripwire listen \
  --syslog siem.internal:514 --syslog-facility local0 --syslog-severity warning \
  --slack-webhook https://hooks.slack.com/services/XXX/YYY/ZZZ \
  --webhook https://alerts.internal/tripwire
```

| Option | What it sends |
| --- | --- |
| `--log FILE` / `--no-log` | one JSON event per line (the shape is shown at the end of the demo) |
| `--webhook URL` | the same JSON event as an HTTP `POST` |
| `--slack-webhook URL` | `{"text": "..."}` for Slack, Mattermost or Rocket.Chat incoming webhooks; `<`, `>` and `&` are escaped so attacker input can't ping `@channel` |
| `--syslog HOST[:PORT]` | RFC 5424 over UDP (default port 514) with structured data |

A syslog message as produced by the formatter (hostname and pid fixed for the
example):

```text
<132>1 2026-12-17T23:10:52.863Z canary01 tripwire 4242 TRIGGERED [tripwire@32473 token_id="9860d8a7357e0568" kind="url" label="IT wiki - VPN notes" src="192.0.2.10" method="GET" hit_id="1"] tripwire: url token 'IT wiki - VPN notes' (9860d8a7357e0568) triggered from 192.0.2.10: GET /t/9860d8a7357e0568 - beacon fetched
```

The message part starts with a UTF-8 BOM as RFC 5424 requires; `32473` is the
private enterprise number reserved for documentation (RFC 5612). Webhook URLs
usually contain a secret, so tripwire only ever prints their scheme and host.

### Flood control

By default each (token, source IP) pair raises at most 5 alerts per 60 seconds
(`--alert-burst`, `--alert-window`). Extra hits are counted but not stored, and
the next alert that gets through says e.g. `beacon fetched (+37 similar
suppressed)`.

### Behind a reverse proxy

Use `--trust-proxy` only when exactly one reverse proxy you control sits in
front of the listener. tripwire then takes the client address from the
**right-most** `X-Forwarded-For` entry (the one your proxy appended; anything to
its left is client-supplied) and applies it to the dashboard's loopback check.

![tripwire listen --help output listing the host, port, log, webhook, Slack webhook, syslog, throttling, dashboard and proxy options](docs/img/listen-help.svg)

## Architecture

```mermaid
flowchart LR
    subgraph Operator
        CLI["tripwire CLI<br/>make / list / hits / revoke"]
        DASH["/dashboard<br/>(loopback only)"]
    end

    subgraph Decoys["Planted decoys"]
        URL[".html / .url / .md<br/>beacon URL"]
        DOC[".docx / .xlsx<br/>external image link"]
        AWS["~/.aws/credentials<br/>fake AKIA key"]
        ENV[".env<br/>fake API key"]
        FILE["any decoy file"]
    end

    Intruder(("someone who<br/>shouldn't be there"))

    CLI -->|generate + register| REG[("SQLite registry<br/>tokens + hits")]
    CLI --> Decoys
    Intruder -->|opens / clicks / uses| Decoys
    URL -->|GET /t/:id| L["Listener<br/>ThreadingHTTPServer<br/>limits + throttle"]
    DOC -->|GET /t/:id.gif| L
    AWS -->|SigV4 Credential=AKIA...| L
    ENV -->|Bearer / X-API-Key| L
    FILE -.->|atime / mtime / hash| W["Watcher<br/>(polling)"]
    L --> REG
    W --> REG
    L --> A["AlertSink"]
    W --> A
    A --> C1["console"]
    A --> C2["alerts.jsonl"]
    A -.->|optional| C3["webhook / Slack"]
    A -.->|optional| C4["syslog (UDP)"]
    REG --> DASH
```

| Module | Responsibility |
| --- | --- |
| `tripwire/registry.py` | SQLite schema and migrations, token + hit CRUD, digest-based secret lookup, thread-safe |
| `tripwire/generators.py` | builds every decoy type (OOXML by hand with `zipfile`) |
| `tripwire/listener.py` | HTTP routes, request limits, secret extraction, beacon matching |
| `tripwire/ratelimit.py` | per-(token, source) sliding-window alert throttle |
| `tripwire/watcher.py` | stat/hash baselines and change detection |
| `tripwire/alerts.py` | console / JSONL / webhook / Slack / syslog fan-out |
| `tripwire/sanitize.py` | escapes control, ANSI and bidi characters in untrusted text |
| `tripwire/dashboard.py` | the single-file dashboard page and its CSP |
| `tripwire/cli.py` | argparse front end |

## Token types

| Type | What gets planted | How it is detected | Caveats |
| --- | --- | --- | --- |
| `url` | Unique URL `http://host:port/t/<id>`; `-o x.html` (hidden 1x1 image), `x.url` (Windows shortcut), `x.md` (link + image) or plain text | Any request to `/t/<id>` | Mail/link scanners and preview bots may fetch it too: check the user agent before panicking |
| `aws-creds` | `~/.aws/credentials`-style profile with an `AKIA...` key id and 40-char secret | Key id presented to the listener (SigV4 `Authorization` header or `X-Amz-Credential`), **and** file read/modify via `watch` | Real AWS-key canaries need an AWS account and CloudTrail. This local version only fires if the key is used against **your** decoy endpoint (e.g. an internal "S3 gateway" DNS name pointed at the listener) or if the file itself is touched |
| `api-key` | `.env` with `BILLING_API_BASE` (the listener's `/api/v1`) and `BILLING_API_KEY` | Key seen in `Authorization: Bearer`, `X-API-Key`, basic auth or `?api_key=` on **any** path; decoy API answers `401`. Also watched as a file | Only fires if the attacker calls the decoy base URL (that's the bait) |
| `docx` / `xlsx` | Minimal Office Open XML document whose only image is an external relationship (`TargetMode="External"`) to `/t/<id>.gif` | Office fetching the image when the document is opened | **Best-effort.** Protected View, "block external content" policies, Mark-of-the-Web and non-Microsoft viewers may block or prompt. Treat as a bonus signal, not a guarantee |
| `file-watch` | Any existing file you choose (`-o path`) | `tripwire watch` polls atime, mtime, size and SHA-256 | See access-time notes below |

### A note on access times

"Someone *read* the file" relies on the OS updating `atime`, which often doesn't:

- **Linux** usually mounts with `relatime`: atime only updates if it was older
  than mtime or more than 24h old. `noatime` disables it entirely. Modification
  and deletion are always detected.
- **Windows** may have last-access updates disabled
  (`fsutil behavior query disablelastaccess`).
- **macOS** APFS behaves similarly to `relatime`.

The watcher re-stats after hashing so its own reads never count as an access.
For reliable read detection, pair tripwire with OS auditing (auditd, Windows
SACLs / Event 4663) on the same decoy.

### MITRE ATT&CK / D3FEND mapping

tripwire is a **detection** control. The mapping describes what each decoy is
positioned to catch, not a guarantee that every instance will be caught.

| Technique the decoy is designed to catch | ATT&CK ID | Token types |
| --- | --- | --- |
| Unsecured Credentials: Credentials In Files | T1552.001 | `aws-creds`, `api-key`, `file-watch` |
| Valid Accounts: Cloud Accounts (attempted use of stolen keys) | T1078.004 | `aws-creds` |
| Data from Network Shared Drive | T1039 | `docx`, `xlsx`, `url` |
| Data from Information Repositories | T1213 | `url` (`.md` in wikis / repos) |
| Data from Local System | T1005 | `file-watch` |
| File and Directory Discovery (when atime is reliable) | T1083 | `file-watch` |

| D3FEND countermeasure | ID | Implemented by |
| --- | --- | --- |
| Decoy File | D3-DF | `docx`, `xlsx`, `file-watch`, `url` wrappers |
| Decoy User Credential | D3-DUC | `aws-creds`, `api-key` |
| Decoy Network Resource | D3-DNR | the listener's `/api/v1` and `/aws` endpoints |

## Security of tripwire itself

The listener faces whoever finds the bait, so it is built to be boring and hard
to abuse:

- Binds to `127.0.0.1` by default; `/dashboard` and `/api/hits` are refused to
  non-loopback clients, and to requests whose `Host` isn't a loopback name
  (DNS rebinding), unless you pass `--public-dashboard`.
- Request target ≤ 8 KiB, headers ≤ 16 KiB, body ≤ 64 KiB (drained, never
  stored). Chunked bodies and invalid or conflicting `Content-Length` are
  refused and the connection is closed. Sockets time out after 10 s and
  concurrent connections are capped.
- Error pages are static: nothing from the request is ever echoed back.
- Every stored or logged field is length-capped and has control, ANSI and bidi
  characters escaped, so a malicious user agent can't forge log lines or
  repaint your terminal.
- Planted secrets are matched by SHA-256 digest and a constant-time comparison;
  all SQL is parameterised. Secrets are masked in `/api/hits` and the dashboard.
- Token ids are 64-bit random (`secrets.token_hex(8)`); unknown, revoked and
  valid ids get identical responses.
- The registry database and alert log are created owner-only (POSIX `0600`).
- The dashboard's CSP allows only its own inline script and style by hash.

## Limitations

- Single-node, polling watcher; no inotify / `ReadDirectoryChangesW` yet.
- The listener speaks plain HTTP. Put it behind a reverse proxy if you need TLS.
- AWS detection is local only (see the table): it is *not* a replacement for a
  real CloudTrail-backed canary.
- Office beacons depend on the client fetching external images.
- No authentication on the dashboard beyond the loopback restriction.
- Syslog is UDP only (no TCP/TLS transport), so delivery isn't guaranteed.
- A valid beacon does slightly more work (a database write) than an invalid one,
  so response timing could in principle hint at validity to a patient attacker.
- SQLite is fine for a home lab or a small estate, not for thousands of hits per
  second.

## Roadmap

- [ ] Native file events (inotify / `ReadDirectoryChangesW`) with polling fallback
- [ ] DNS beacon tokens (unique hostname -> tiny authoritative DNS responder)
- [x] Syslog output for SIEM ingestion (RFC 5424/UDP); CEF and TCP/TLS still to do
- [ ] Optional TLS for the listener
- [ ] PDF decoy and Git `config` remote-URL decoy
- [x] Rate-limit repeated hits from scanners

## Contributing

Issues and pull requests are welcome. Please open an issue first for anything
large. Development setup:

```bash
python -m pip install -e . ruff mypy coverage build twine
python -m ruff check . && python -m ruff format --check .
python -m mypy
python -m coverage run -m unittest discover -s tests && python -m coverage report
python examples/demo.py
```

Tests only use `127.0.0.1` sockets and temporary directories; no external
network access is needed. CI runs lint, type checks, the test matrix (Linux on
Python 3.10 and 3.12, Windows on 3.12) with a coverage floor, and builds the
package and Docker image.

## Releasing

1. Update `version` in `pyproject.toml` and `tripwire/__init__.py`, and move the
   `Unreleased` notes in [CHANGELOG.md](CHANGELOG.md) under the new version.
2. Tag and push: `git tag v0.4.0 && git push origin v0.4.0`.
3. [`.github/workflows/release.yml`](.github/workflows/release.yml) checks the
   tag matches the version, builds the sdist and wheel, runs `twine check`,
   creates a GitHub Release with the files attached, and publishes to PyPI.

PyPI publishing uses [trusted publishing](https://docs.pypi.org/trusted-publishers/):
before the first release the project owner must add a trusted publisher on
pypi.org (owner `elsyian`, repository `tripwire-tokens`, workflow `release.yml`,
environment `pypi`) and create a `pypi` environment in the GitHub repository
settings. No API token is stored in the repository.

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Licence

MIT, see [LICENSE](LICENSE).
