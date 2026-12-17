# tripwire-tokens

**Leave bait on your own network. Know the moment someone takes it.**

[![CI](https://github.com/elsyian/tripwire-tokens/actions/workflows/ci.yml/badge.svg)](https://github.com/elsyian/tripwire-tokens/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

`tripwire` is a small, self-hosted honeytoken toolkit. You generate decoys (a
link nobody should click, an AWS credentials file nobody should use, a
"Salary Review" document nobody should open), plant them somewhere an intruder
would go looking, and run a tiny listener that alerts you when one of them is
touched. Everything runs locally: no SaaS, no accounts, no third-party callbacks,
standard library only.

> **Defensive use only.** Plant tokens on systems, shares and repositories that
> you own or are explicitly authorised to protect. Tripwire only *records request
> metadata* (time, source IP, user agent, path); it never runs anything against,
> or collects data from, whoever triggers a token.

---

## Why I built this

I work as a cyber security consultant, and the idea I keep coming back to in
zero-trust conversations is *assume breach*: if someone is already inside, how
quickly would you know? Deception is one of the cheapest answers I know of. A
decoy has no legitimate use, so any interaction with it is a high-signal alert
with almost no false positives.

Hosted canary services do this brilliantly, but I wanted to understand how the
pieces actually work (Office external relationships, SigV4 headers, atime
semantics...) by building a minimal version myself. This is that: a learning
project that I've tried to make tidy, tested and honest about its limits.

## Features

- **Six token types**: URL beacons (`.html`, `.url`, `.md` wrappers), fake AWS
  credentials, fake API keys in a `.env`, `.docx` and `.xlsx` documents that phone
  home, and watched decoy files.
- **One listener** (`ThreadingHTTPServer`) that recognises beacon URLs *and*
  planted secrets wherever they turn up: bearer tokens, `X-API-Key`, basic auth,
  SigV4 `Credential=`, `X-Amz-Credential` and common query parameters.
- **File watcher** that polls decoys for access / modification / deletion
  (atime, mtime, size and SHA-256) without tripping over its own reads.
- **Alerts** to a coloured console line, a JSON-lines log, and an optional
  webhook (off by default; delivered on a background thread).
- **Live dashboard** at `/dashboard`: one self-contained HTML page, no external
  assets, loopback-only by default, attacker-controlled strings rendered with
  `textContent` under a strict CSP.
- **Quiet by design**: unknown, revoked and valid token URLs return the same
  1x1 GIF; the server announces itself as plain `nginx`.
- SQLite registry, zero dependencies, Python 3.9+, 34 unit tests, CI on Linux and Windows.

## Quick start

```bash
git clone https://github.com/elsyian/tripwire-tokens.git
cd tripwire-tokens
python -m pip install .        # or just use `python -m tripwire ...` from the repo

# 1. plant a few decoys (the URL baked into them should point at your listener)
tripwire make url       --label "IT wiki - VPN notes"  -o decoys/vpn-notes.html
tripwire make aws-creds --label "jump box ~/.aws"      -o decoys/credentials
tripwire make api-key   --label "billing service .env" -o decoys/.env
tripwire make docx      --label "HR share" --title "Salary Review 2027" -o "decoys/Salary Review 2027.docx"
tripwire make file-watch --label "KeePass decoy"       -o decoys/passwords.kdbx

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

## 2-minute demo

`examples/demo.py` does the whole loop on `127.0.0.1` inside a temp folder:
plants five decoys, plays the intruder, then prints the alerts, `list` and
`hits`. It stops the listener and deletes everything when finished.

```bash
python examples/demo.py
```

Real output from my machine (Windows 11, Python 3.15; temp path shortened):

```text
=== 1. plant some decoys ===
[+] created url token 8681d119bada8925  label="IT wiki - VPN notes"
    wrote  %TEMP%\tmpjq2cezsv\decoys\vpn-notes.html
    trigger URL: http://127.0.0.1:65205/t/8681d119bada8925
[+] created aws-creds token 66492ea42ac365bb  label="jump box ~/.aws"
    wrote  %TEMP%\tmpjq2cezsv\decoys\credentials
    access key id: AKIAT735LBUQ4JHGVHYO
    decoy endpoint: http://127.0.0.1:65205/aws/
[+] created api-key token 9288ce6b5d8c97e1  label="billing service .env"
    wrote  %TEMP%\tmpjq2cezsv\decoys\.env
    api key: sk_int_pHDfFu5ab93Gfy2VmDdFcAlQhI2hZc62
    decoy endpoint: http://127.0.0.1:65205/api/v1
[+] created docx token 6b397b3aee6a7386  label="HR share"
    wrote  %TEMP%\tmpjq2cezsv\decoys\Salary Review 2027.docx
    embedded URL: http://127.0.0.1:65205/t/6b397b3aee6a7386.gif
    best-effort: Office may block or prompt for external content
[+] created file-watch token be812ab84c46c319  label="KeePass decoy"
    wrote  %TEMP%\tmpjq2cezsv\decoys\passwords.kdbx
    run `tripwire watch` to monitor this file

=== 2. an 'intruder' pokes around ===
[ALERT] url token 'IT wiki - VPN notes' (8681d119bada8925) triggered
  2026-12-17T01:40:22+00:00  from 127.0.0.1  GET /t/8681d119bada8925
  beacon fetched  ua: Mozilla/5.0 (Windows NT 10.0) Edge/131
[ALERT] api-key token 'billing service .env' (9288ce6b5d8c97e1) triggered
  2026-12-17T01:40:22+00:00  from 127.0.0.1  GET /api/v1/invoices
  api-key presented to /api/v1/invoices  ua: python-requests/2.32
[ALERT] aws-creds token 'jump box ~/.aws' (66492ea42ac365bb) triggered
  2026-12-17T01:40:22+00:00  from 127.0.0.1  GET /aws/
  aws-creds presented to /aws/  ua: aws-cli/2.17.0
[ALERT] docx token 'HR share' (6b397b3aee6a7386) triggered
  2026-12-17T01:40:22+00:00  from 127.0.0.1  GET /t/6b397b3aee6a7386.gif
  beacon fetched  ua: Microsoft Office Word 2016
[ALERT] file-watch token 'KeePass decoy' (be812ab84c46c319) triggered
  2026-12-17T01:40:22+00:00  from local  FILE %TEMP%\tmpjq2cezsv\decoys\passwords.kdbx
  modified (size 256 -> 262)  ua: tripwire-watch

=== 3. tripwire list ===
ID                TYPE        LABEL                 HITS  ACTIVE  CREATED (UTC)        PLANTED AT
----------------  ----------  --------------------  ----  ------  -------------------  ----------------------------------------
be812ab84c46c319  file-watch  KeePass decoy         1     yes     2026-12-17 01:40:22  ...emp\tmpjq2cezsv\decoys\passwords.kdbx
6b397b3aee6a7386  docx        HR share              1     yes     2026-12-17 01:40:22  ...2cezsv\decoys\Salary Review 2027.docx
9288ce6b5d8c97e1  api-key     billing service .env  1     yes     2026-12-17 01:40:22  ...ta\Local\Temp\tmpjq2cezsv\decoys\.env
66492ea42ac365bb  aws-creds   jump box ~/.aws       1     yes     2026-12-17 01:40:22  ...l\Temp\tmpjq2cezsv\decoys\credentials
8681d119bada8925  url         IT wiki - VPN notes   1     yes     2026-12-17 01:40:22  ...emp\tmpjq2cezsv\decoys\vpn-notes.html

=== 4. tripwire hits ===
TIME (UTC)           TOKEN             LABEL                 SOURCE     METHOD  DETAIL
-------------------  ----------------  --------------------  ---------  ------  -------------------------------------
2026-12-17 01:40:22  be812ab84c46c319  KeePass decoy         local      FILE    modified (size 256 -> 262)
2026-12-17 01:40:22  6b397b3aee6a7386  HR share              127.0.0.1  GET     beacon fetched
2026-12-17 01:40:22  66492ea42ac365bb  jump box ~/.aws       127.0.0.1  GET     aws-creds presented to /aws/
2026-12-17 01:40:22  9288ce6b5d8c97e1  billing service .env  127.0.0.1  GET     api-key presented to /api/v1/invoices
2026-12-17 01:40:22  8681d119bada8925  IT wiki - VPN notes   127.0.0.1  GET     beacon fetched

=== 5. alerts.jsonl (first line) ===
{"detail": "beacon fetched", "event": "tripwire.triggered", "hit_id": 1, "method": "GET", "request_path": "/t/8681d119bada8925", "source_ip": "127.0.0.1", "token": {"id": "8681d119bada8925", "kind": "url", "label": "IT wiki - VPN notes", "path": "...\\decoys\\vpn-notes.html"}, "ts": "2026-12-17T01:40:22+00:00", "user_agent": "Mozilla/5.0 (Windows NT 10.0) Edge/131"}

[demo complete - listener stopped, temp files removed]
```

(The keys above are random strings in the right *shape*. They are not, and
never were, valid anywhere.)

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
    URL -->|GET /t/:id| L["Listener<br/>ThreadingHTTPServer"]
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
    A -.->|optional| C3["webhook (POST JSON)"]
    REG --> DASH
```

| Module | Responsibility |
| --- | --- |
| `tripwire/registry.py` | SQLite schema, token + hit CRUD, thread-safe |
| `tripwire/generators.py` | builds every decoy type (OOXML by hand with `zipfile`) |
| `tripwire/listener.py` | HTTP routes, secret extraction, beacon matching |
| `tripwire/watcher.py` | stat/hash baselines and change detection |
| `tripwire/alerts.py` | console / JSONL / webhook fan-out |
| `tripwire/dashboard.py` | the single-file dashboard page |
| `tripwire/cli.py` | argparse front end |

## Token types

| Type | What gets planted | How it is detected | Caveats |
| --- | --- | --- | --- |
| `url` | Unique URL `http://host:port/t/<id>`; `-o x.html` (hidden 1x1 image), `x.url` (Windows shortcut), `x.md` (link + image) or plain text | Any request to `/t/<id>` | Mail/link scanners and preview bots may fetch it too: check the user agent before panicking |
| `aws-creds` | `~/.aws/credentials`-style profile with an `AKIA...` key id and 40-char secret | Key id presented to the listener (SigV4 `Authorization` header or `X-Amz-Credential`), **and** file read/modify via `watch` | Real AWS-key canaries need an AWS account and CloudTrail. This local version only fires if the key is used against **your** decoy endpoint (e.g. an internal "S3 gateway" DNS name pointed at the listener) or if the file itself is touched |
| `api-key` | `.env` with `BILLING_API_BASE` (the listener's `/api/v1`) and `BILLING_API_KEY` | Key seen in `Authorization: Bearer`, `X-API-Key`, basic auth or `?api_key=` on **any** path; decoy API answers `401`. Also watched as a file | Only fires if the attacker calls the decoy base URL (that's the bait) |
| `docx` / `xlsx` | Minimal Office Open XML document whose only image is an external relationship (`TargetMode="External"`) to `/t/<id>.gif` | Office fetching the image when the document is opened | **Best-effort.** Protected View, "block external content" policies, Mark-of-the-Web and non-Microsoft viewers may block or prompt. Treat as a bonus signal, not a guarantee |
| `file-watch` | Any existing file you choose (`-o path`) | `tripwire watch` polls atime, mtime, size and SHA-256 | See atime notes below |

### A note on access times

"Someone *read* the file" relies on the OS updating `atime`, which often doesn't:

- **Linux** usually mounts with `relatime`: atime only updates if it was older
  than mtime or more than 24h old. `noatime` disables it entirely. Modification
  and deletion are always detected.
- **Windows** may have last-access updates disabled
  (`fsutil behavior query disablelastaccess`). Recent versions enable it on
  small system volumes only.
- **macOS** APFS behaves similarly to `relatime`.

The watcher re-stats after hashing so its own reads never count as an access.
For reliable read detection, pair tripwire with OS auditing (auditd, Windows
SACLs / Event 4663) on the same decoy.

## MITRE ATT&CK / D3FEND mapping

Tripwire is a **detection** control. Where it maps cleanly:

| Technique the decoy is designed to catch | ATT&CK ID | Token types |
| --- | --- | --- |
| Unsecured Credentials: Credentials In Files | T1552.001 | `aws-creds`, `api-key`, `file-watch` |
| Valid Accounts: Cloud Accounts (attempted use of stolen keys) | T1078.004 | `aws-creds` |
| Data from Network Shared Drive | T1039 | `docx`, `xlsx`, `url` |
| Data from Information Repositories | T1213 | `url` (`.md` in wikis / repos) |
| File and Directory Discovery (when atime is reliable) | T1083 | `file-watch` |

| D3FEND countermeasure | ID | Implemented by |
| --- | --- | --- |
| Decoy File | D3-DF | `docx`, `xlsx`, `file-watch`, `url` wrappers |
| Decoy User Credential | D3-DUC | `aws-creds`, `api-key` |
| Decoy Network Resource | D3-DNR | the listener's `/api/v1` and `/aws` endpoints |

## Security of tripwire itself

- Listener binds to `127.0.0.1` by default; `/dashboard` and `/api/hits` are
  refused to non-loopback clients unless you pass `--public-dashboard`.
- Request bodies are drained (max 64 KiB) but never stored; stored fields are
  length-capped.
- Secrets are masked in `/api/hits` and the dashboard.
- Token ids are 64-bit random (`secrets.token_hex(8)`), so they can't be guessed
  or enumerated, and invalid ids get the same response as valid ones.
- `--trust-proxy` (use `X-Forwarded-For`) is off by default, because a client can spoof it.

## Limitations

- Single-node, polling watcher; no inotify / ReadDirectoryChangesW yet.
- The listener speaks plain HTTP. Put it behind a reverse proxy if you need TLS.
- AWS detection is local only (see table): it is *not* a replacement for a real
  CloudTrail-backed canary.
- Office beacons depend on the client fetching external images.
- No authentication on the dashboard beyond the loopback restriction.
- SQLite is fine for a home lab or a small estate, not for thousands of hits per second.

## Roadmap

- [ ] Native file events (inotify / `ReadDirectoryChangesW`) with polling fallback
- [ ] DNS beacon tokens (unique hostname -> tiny authoritative DNS responder)
- [ ] Syslog / CEF output for SIEM ingestion
- [ ] Optional TLS for the listener
- [ ] PDF decoy and Git `config` remote-URL decoy
- [ ] Rate-limit and de-duplicate repeated hits from scanners

## Development

```bash
python -m unittest discover -s tests -v   # 34 tests, ~3 s, no network beyond 127.0.0.1
python examples/demo.py                   # end-to-end walkthrough
```

## License

MIT, see [LICENSE](LICENSE).
