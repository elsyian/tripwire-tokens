# Cheap tripwires: honeytokens for small networks

Most small networks have no SOC, no EDR budget and nobody reading logs at 3 a.m.
What they can have is a handful of things that nobody should ever touch, wired
to an alert. That's the whole idea behind honeytokens, and it's why I think
they're the best detection you can get for almost no money.

This write-up covers what honeytokens catch, where to put them, why the signal
is so clean, where they fall short, and how they map to MITRE D3FEND and
ATT&CK. The examples use [tripwire](../README.md), but the ideas apply to any
canary tool.

## What a honeytoken is

A honeytoken is a piece of data with no legitimate use: a credentials file for
an account that doesn't exist, a link nobody was ever sent, a spreadsheet called
`Salary Review 2027.xlsx` in a share that nobody needs to open. Each one carries
a unique identifier. When the identifier shows up somewhere - an HTTP request to
a beacon URL, an API key in an `Authorization` header, a changed file hash - you
know which decoy was touched, and roughly when and from where.

Unlike a honeypot, a honeytoken isn't a system to interact with; it's bait. It
only needs to be tempting, and the alert reliable.

## What they detect

Honeytokens are good at catching three things that are otherwise hard to see.

**Credential theft and use.** Attackers who land on a machine go looking for
credentials: `~/.aws/credentials`, `.env` files, scripts with keys hard-coded,
password manager exports. A decoy AWS key or API key sitting in one of those
places will be found by the same tooling (and the same habits) that finds real
ones. When the key is *used* against the decoy endpoint, you get an alert that
says not only "someone was here" but "someone harvested credentials and tried
them" - which is a big step further along an intrusion.

**Data discovery and staging.** Before exfiltrating, attackers browse shares,
wikis and repositories looking for anything valuable. Documents that phone home
when opened, wiki pages with a beacon image and markdown files with a "portal"
link all catch this browsing phase. File watchers catch it at the file-system
level: a decoy that is read, modified, copied or deleted.

**Insider snooping.** The same decoys catch curious insiders. A "Salary Review"
spreadsheet in a share with broad permissions tells you whether someone is
opening files they have no business opening - without monitoring anyone's
normal work.

## Placement strategy

Placement decides whether a honeytoken ever fires. A few rules that work well:

1. **Put bait where an intruder's tools look, not where people work.** Home
   directories of admin and service accounts, deployment folders, CI runners,
   backup shares, jump hosts. Attackers run the same searches every time
   (`*.kdbx`, `credentials`, `.env`, `password`, `id_rsa`); give those searches
   something to find.
2. **Make it plausible for the environment.** A `.env` called
   `billing-service/.env` with a key prefix that matches your naming scheme is
   more convincing than a file called `honeytoken.txt`. Labels in tripwire are
   for *you*; file names and contents are for the intruder.
3. **Make it boring to legitimate users.** Place decoys where nobody has a reason
   to go: an archive folder nobody opens, a share nobody maps, a repository
   branch nobody checks out. Every legitimate touch erodes trust in the alert.
4. **Cover different stages.** A beacon in the wiki (discovery), a credentials
   file on the jump box (credential access), a decoy key pointing at an internal
   "API" hostname (use of credentials). One intrusion often trips more than one,
   and the order tells a story.
5. **Point beacons at a name, not an IP.** Use something like
   `http://files-legacy.internal:8088` so you can move the listener later
   without re-planting everything.
6. **Write down what you planted.** `tripwire list` is the inventory; revoke
   tokens you remove so old copies don't confuse you later.

## Signal quality

The reason honeytokens punch above their weight is the false-positive rate.
Intrusion detection usually means comparing activity to a baseline of normal
behaviour and deciding what's suspicious. A decoy has no normal behaviour. Its
baseline is zero, so any interaction is worth a look.

"Near zero" is not "zero", though, and the residual noise is predictable:

- **Link scanners and previewers.** Mail security gateways, chat apps and
  browsers prefetch URLs. A beacon link that was ever pasted into a chat will
  fire from the chat provider's servers. Check the user agent and source IP
  before escalating.
- **Indexers, backup and antivirus.** These read files and can bump access
  times. Exclude decoy folders from indexing where you can, or rely on
  modification and use-of-credential signals rather than reads.
- **Your own testing.** Revoke test tokens.

tripwire also throttles alerts per token and source address, so a scanner that
hammers a beacon produces a few alerts and a count rather than thousands of
lines.

## Limits

Honeytokens are a cheap layer, not a complete detection strategy. Know where
they're blind:

- **Office documents are best-effort.** A `.docx` beacon works by referencing an
  external image. Files with the Mark of the Web open in Protected View, which
  doesn't fetch external content; group policy can block it altogether; other
  viewers (LibreOffice, preview panes, online viewers) behave differently. Treat
  a document hit as a bonus, not a guarantee.
- **Access times are unreliable.** Linux commonly mounts with `relatime` or
  `noatime`; Windows may have last-access updates disabled; macOS behaves like
  `relatime`. "Someone read the file" is the weakest signal. Modification and
  deletion are reliable; for reliable reads, add OS auditing (auditd rules, or a
  Windows SACL producing event 4663) on the same decoy.
- **A careful attacker can avoid them.** Someone who suspects deception may
  avoid clicking links, test credentials only against real endpoints, or copy
  files off-host before opening them. A decoy AWS key detected locally only
  fires if it's used against *your* endpoint; a real cloud canary needs a real
  cloud account and its audit logs.
- **Network egress matters.** If the machine opening a document can't reach the
  listener, nothing fires. Make sure the beacon hostname resolves and is
  reachable from where the bait is.
- **The listener is a target.** It should be patched, minimal and not reveal
  which ids are valid. tripwire answers known, unknown and revoked ids
  identically, caps request sizes and never echoes input.

## Mapping to D3FEND and ATT&CK

MITRE [D3FEND](https://d3fend.mitre.org/) groups these countermeasures under
*Deceive*, with decoy objects as a sub-category. The relevant techniques:

| D3FEND technique | ID | tripwire implementation |
| --- | --- | --- |
| Decoy File | D3-DF | `docx`, `xlsx`, `file-watch`, `.html`/`.md` wrappers |
| Decoy User Credential | D3-DUC | `aws-creds`, `api-key` |
| Decoy Network Resource | D3-DNR | the listener's `/api/v1` and `/aws` endpoints |
| Decoy Session Token | D3-DST | close relative of the API-key decoy (bearer tokens) |

On the attacker side, the decoys are designed to sit on the path of these
[ATT&CK](https://attack.mitre.org/) techniques:

| Technique | ID | Decoys that catch it |
| --- | --- | --- |
| Unsecured Credentials: Credentials In Files | T1552.001 | `aws-creds`, `api-key`, `file-watch` |
| Valid Accounts: Cloud Accounts (attempted use) | T1078.004 | `aws-creds` |
| File and Directory Discovery | T1083 | `file-watch` (where atime is reliable) |
| Data from Local System | T1005 | `file-watch` |
| Data from Network Shared Drive | T1039 | `docx`, `xlsx`, `url` |
| Data from Information Repositories | T1213 | `url` (`.md` in wikis and repositories) |

The mapping describes what the decoy is *positioned* to detect. It doesn't mean
every instance of those techniques will be caught - only the ones that touch
the bait.

## Legal and ethical notes

Honeytokens are defensive and low-risk, but a few points are worth stating:

- **Only on systems you own or are authorised to protect.** Planting decoys on
  someone else's systems is not defence.
- **Record metadata, not people.** tripwire logs the time, source address, user
  agent and request path. It doesn't fingerprint browsers, run code on the
  client or collect content. Keep it that way: "hacking back" is illegal in most
  jurisdictions and a bad idea everywhere.
- **Alerts contain personal data.** IP addresses and user agents can be personal
  data under laws such as the GDPR. Keep alert logs access-controlled, keep them
  only as long as you need them, and cover them in your privacy notice or
  acceptable-use policy where that applies.
- **Insiders have rights too.** If decoys are part of insider-risk monitoring
  in an organisation, involve whoever owns HR and legal policy before
  deploying, and treat a hit as a reason to ask questions, not as proof.
- **Fake credentials must stay fake.** Generated keys are random strings in the
  right shape. Never seed a decoy with a real, revoked or "low-privilege" key.

## Summary

A honeytoken costs minutes to plant and nothing to run, and when it fires it's
almost always worth reading. Plant a few where an intruder would look, point
them at a listener you control, and pair them with the logging you already
have. They won't catch everything, but what they catch is rarely noise.
