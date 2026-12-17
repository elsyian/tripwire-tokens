# Security policy

tripwire is a detection tool, so bugs in it matter twice: they can hide an
intrusion, or give an intruder a foothold on the machine that is meant to catch
them. Reports are very welcome.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.4.x | Yes |
| < 0.4 | No - please upgrade |

Only the latest minor release receives fixes.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability
reporting instead:

1. Go to the repository's **Security** tab.
2. Choose **Report a vulnerability**
   (direct link: <https://github.com/elsyian/tripwire-tokens/security/advisories/new>).
3. Include the version (`tripwire --version`), how it is deployed (pip, Docker,
   behind a proxy...), the steps to reproduce, and the impact you expect.

Please remove real IP addresses, hostnames, token ids and secrets from logs you
attach.

## What to expect

This is a personal open-source project maintained in spare time, so these are
targets rather than guarantees:

- Acknowledgement within **5 working days**.
- An initial assessment (accepted / need more information / not a vulnerability)
  within **14 days**.
- For accepted issues, a fix or mitigation in a release as soon as practical,
  normally within **90 days**, coordinated with you before details are published.
- Credit in the advisory and changelog if you would like it.

## Scope

In scope:

- The `tripwire` Python package and CLI in this repository.
- The listener (`tripwire listen`), dashboard and `/api/hits` endpoint: e.g.
  request smuggling or parsing bugs, reflection/XSS, authentication bypass of the
  loopback restriction, denial of service from a single client, log injection.
- Anything that lets an attacker learn whether a token id or planted secret is
  valid, or suppress alerts for a token they have touched.
- The generated decoy files (e.g. a decoy that harms the person opening it).
- The Dockerfile and the GitHub workflows in this repository.

Out of scope:

- Detection gaps that are already documented as limitations (for example Office
  Protected View blocking document beacons, or file systems that don't update
  access times).
- Attacks that require control of the operator's account, the registry database
  or the host running the listener.
- Running the dashboard with `--public-dashboard` on an untrusted network: it
  has no authentication by design and the README says so.
- Findings from automated scanners without a demonstrated impact.

## Safe use

tripwire is for defending systems **you own or are explicitly authorised to
protect**. Don't plant tokens on other people's systems, and don't use the
decoys to collect information about anyone. The listener only records request
metadata (time, source address, user agent, method, path); please keep it that
way in any fork or contribution.
