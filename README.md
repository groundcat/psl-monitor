# PSL Monitor

Monitors the [Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat) for entries whose
domains have **expired**, become **defunct**, or **changed hands**, and tracks **`_psl` TXT compliance**
of private-section entries. Built for PSL maintainers: engineering-facing UI, colour-coded findings,
history and diffs of every scan, weekly email reports.

Single Go binary, SQLite database file, no external services besides public DNS resolvers and RDAP.

## Quick start (Docker)

```sh
git clone --recurse-submodules https://github.com/groundcat/psl-monitor.git
cd psl-monitor
cp .env.example .env        # set ADMIN_USERNAME / ADMIN_PASSWORD and SMTP_*
docker compose up -d --build   # or: make up
open http://localhost:8080
```

Already cloned without `--recurse-submodules`? Run `git submodule update --init` (or `make whois-init`).
This fetches the WHOIS fallback.

The database lives in the `pslmon-data` volume (`/data/pslmon.db`) and survives container
rebuilds. If no admin is configured in `.env`, the first visit shows a setup page.

On a fresh install the scheduler starts the jobs at their next configured UTC time. To populate
data right away, open **Workers** and start, in this order: *DNS check (private)*, *_psl TXT scan*,
*RDAP scan (private)*, *DNS check (ICANN)*.

Admin CLI (inside the container):

```sh
docker compose exec pslmon pslmon user create alice 'long-password-here' alice@example.org
docker compose exec pslmon pslmon user reset-password alice 'new-long-password'
```

## What is monitored

| | Private section | ICANN section |
|---|---|---|
| Target | ICANN suffix + 1 label of every rule (`foo.bar.edu.pl`, `*.baz.bar.edu.pl` → `bar.edu.pl`) | every rule name (`edu.pl`, `*.kawasaki.jp` → `kawasaki.jp`) |
| DNS NS check | daily (default) | weekly (default) |
| RDAP scan | monthly + automatically on any DNS anomaly | quarterly (disabled by default) + on anomaly |
| `_psl` TXT | weekly, per rule | n/a |

Suffix extraction implements the full PSL algorithm (normal, `*.` wildcard, `!` exception rules)
using the ICANN rules only; comments are stripped and each rule ends at the first whitespace.
`// VERSION:` and `// COMMIT:` identify each downloaded list; a **snapshot** with the rule diff is
stored whenever the content changes.

### Detection logic

* **Resolver pool**: queries are spread across public resolvers (Cloudflare, Google, Quad9,
  OpenDNS by default; configurable) with per-resolver rate limits. Resolvers that keep failing are
  benched for a while. Each target has a hard deadline so timeouts never stall a scan.
* **Negative answers** (NXDOMAIN / NODATA / SERVFAIL) only count once a resolver from a
  **second provider** agrees; a single positive answer wins. Timeouts on at least 2 providers count
  as "missing". Local or resolver errors are *inconclusive*: they neither advance nor reset counters.
* **Unchanged NS** means at least one baseline NS is still present. Resolvers returning different
  subsets (`ns1,ns2` vs `ns1,ns2,ns3`) are unioned and treated as unchanged. The baseline follows
  gradual migrations.
* **Grace period** (default 5 **distinct UTC days**):
  * had NS → missing on 5 days → `defunct`
  * NS set fully disjoint from the baseline on 5 days → `changed` (possible change of hands; the baseline
    stays until an admin accepts the new NS)
  * running a check twice on the same day does not advance the counters
* **Parking detection**: NS hosts are matched against the community parking-NS list, their parent
  domains, and keywords (`park`, `expired`, `renew`, …). All three are editable in Settings.
* **RDAP** (IANA bootstrap, refreshed daily, plus the community extra-servers list; TLDs go through `rdap.iana.org`): creation and expiry
  dates are cached on every lookup, and errors never overwrite cached data. A changed creation date
  means the domain was **re-registered**. Each RDAP server gets its own worker pool with adaptive
  throttling (honours `Retry-After`, halves its rate on 429), so a slow registry never holds up the
  others. When RDAP is unavailable, the WHOIS fallback takes over; only TLDs with neither show as `unsupported`.
* **WHOIS / web-WHOIS fallback**: see [below](#whois-fallback).
* **`_psl` TXT**: `_psl.<rule>` (wildcards: the name below `*.`) must contain a PR link. Rules in the
  upstream `missingTXT` exemption list (embedded; can be refreshed from GitHub on the TXT page) are
  grandfathered.
* **Keep-in-place indicator**: guideline revision
  808fa54 of the former wiki (2022-02-02, Jothan Frakes; the text now lives in
  [`docs/guidelines.md`](https://github.com/publicsuffix/list/blob/main/docs/guidelines.md#rfc8553-dns-authentication)) added
  *"LEAVE THESE _psl IN PLACE WITHIN YOUR ZONES POST-VALIDATION IN ORDER TO ANNOUNCE CONTINUED
  INCLUSION IS DESIRED"*, and missing records will be used to find stale entries for removal. Private
  rules added after that change are tagged **keep _psl**. Rules already on the list at PSL commit
  `b014d57` (2022-02-01) are tagged **808fa54-exempt**. You can filter on this on the Rules and
  `_psl` TXT pages. The exempt set is embedded in `internal/compliance/pre808fa54.txt`; regenerate it
  with `go run scripts/gen-baseline.go keeptxt`.
* **`security.txt`** (private suffixes submitted from **2026-12-06** on): the
  [PR template](https://github.com/publicsuffix/list/blob/main/.github/pull_request_template.md)
  requires an [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) file at
  `https://<suffix>/.well-known/security.txt`, and `psltool` validates it. A rule counts as submitted
  on or after that date if it first appeared in the list then. Rules already listed at PSL commit
  `6337af6` (2026-12-05) are exempt (`internal/compliance/pre20261206.txt`, regenerate with
  `go run scripts/gen-baseline.go sectxt`) and are never fetched. The weekly **security.txt scan**
  applies the same checks as `psltool` (HTTPS without a downgrade redirect, HTTP 200, `text/plain`,
  `Contact`, RFC 3339 `Expires` not passed; wildcards are checked at their base name). Missing,
  invalid or expired files raise `security_txt` (medium). Timeouts and 5xx are `unknown` and keep
  the last conclusive result. The scanner refuses to connect to non-public IP addresses, since suffix
  DNS is controlled by third parties. Results are on the public **security.txt** page and as a column
  on Rules and target pages; tune concurrency and timeout in Settings.

### Severity & confidence

| Severity | Typical cause |
|---|---|
| **critical** | RDAP expired / 404 (dropped) / pending delete / creation date changed; defunct with RDAP confirmation; changed + parked |
| **high** | NS changed for full grace period; defunct without RDAP; parked NS; expiring ≤ 30 d; RDAP hold; new ICANN suffix registration / delegation |
| **medium** | defunct but registration active (lame delegation); expiring ≤ 90 d; newly registered; `_psl` TXT missing; required `security.txt` missing / invalid / expired |
| **low** | inside grace period; private entry with < 1 year left (PSL expects > 1 year) |
| **info** | resolvers disagreed |

Each finding also carries a confidence (`confirmed` / `high` / `medium` / `low`). See the in-app **Help** page.

**Stale ICANN expiry dates.** If an ICANN-section suffix still has a registry record long after
its expiry date (365 days by default; admins can change this with *Stale ICANN expiry cutoff* in
Settings), the record is almost certainly a registry-reserved object and the date means nothing, so
`expired` is not raised. Other signals, such as defunct DNS or hold status, are still evaluated.
Private-section domains are always flagged when expired.

## WHOIS fallback

RDAP is always tried first. Many ccTLDs have no RDAP, and some registries' RDAP servers time out
or omit the expiry date. For those cases the app falls back to
[reg233/whois-domain-lookup](https://github.com/reg233/whois-domain-lookup), a PHP project
with maintained WHOIS server lists, **web-based WHOIS scrapers** for registries without port-43
access, and per-ccTLD parsers.

| RDAP answer | What happens |
|---|---|
| found, with expiry | RDAP only |
| found, **no expiry** (e.g. `.at`, `.eu`) | WHOIS fills in expiry/creation; source `rdap+whois` |
| **no server** for the TLD | WHOIS answer is used; source `whois` |
| **error / timeout** | WHOIS answer is used; source `whois` |
| not found (404) | authoritative: WHOIS is not consulted |

On startup the app also loads the upstream's `rdap-servers-extra.json` (RDAP servers missing from
the IANA bootstrap, e.g. `.ch`, `.de`, `.co`, and deeper suffixes such as `br.com`), so more domains
get proper RDAP before WHOIS is needed at all. Manual overrides in Settings take precedence.

The data source of every cached record is shown on the target page and in tables. You can filter on
it in advanced search (*registration source*). Errors from the fallback never overwrite good cached data.

**How it is integrated**

* The upstream repo is a **git submodule** at `third_party/whois-domain-lookup`, pinned to a commit
  and tracking `main`. The PHP code is used as-is, with no fork and no patches.
* `docker compose` builds it into an internal sidecar (`whois`, image `psl-monitor-whois`,
  Dockerfile in `docker/whois/`). It is not published on the host. The Go app calls its JSON API
  (`/src/index.php?domain=…&whois=1&json=1`) through `internal/whoisfb`, with per-TLD concurrency and
  rate limits (WHOIS servers ban aggressive clients) and retries only on transient errors.
* Configure it with `WHOIS_FALLBACK_URL` (set automatically by compose), the optional
  `WHOIS_FALLBACK_PASSWORD` (upstream `SITE_PASSWORD`, sent as a SHA-256 bearer token) and
  `WHOIS_USER_AGENT`. You can disable it or tune it on the Settings page. The Workers page shows its
  status, upstream version and counters.

**Updating the upstream**

```sh
make whois-status          # pinned vs. latest upstream commit + changelog
make whois-update          # move the pin to upstream main (review, then commit)
make whois-update-commit   # same, and commit
docker compose up -d --build whois
```

When deploying, `make deploy` runs `git pull`, syncs the submodule to the **committed** pin, and
rebuilds. Production therefore runs exactly the reviewed upstream version, never an untested `main`.
A weekly GitHub Action (`.github/workflows/whois-upstream.yml`) opens a PR whenever upstream has new
commits, and CI runs a live fallback test against the pinned PHP code.

Without Docker (development): run the submodule with any PHP ≥ 8.1 (curl, mbstring, dom, intl), for example
`php -S 127.0.0.1:18090 -t third_party/whois-domain-lookup`, and set
`WHOIS_FALLBACK_URL=http://127.0.0.1:18090`.

## UI

Dashboard · Flagged · Private · ICANN · PR (per-rule PR history, open-PR review grids) · `security.txt` · Advanced search (TLD, parent suffix, entity, NS
substring, RDAP expiry/creation ranges, flags, DNS state, TXT status, parked, removed) · `_psl`
TXT · Rules · Events · Snapshots · Workers (live progress, resolver and RDAP server health,
manual runs) · Runs (logs, per-run events, **diff between any two runs**) · Schedule · Settings ·
Users · Account. Every list can be exported as txt/csv, and filter URLs can be bookmarked.

Targets can be **acknowledged** (hidden from "unacknowledged" until a *new* flag type appears),
annotated, re-checked on demand, or have their current NS **accepted as the new baseline**. All of
these also work in bulk.

### DNSSEC

The public `/dnssec` page lists active **PRIVATE** targets once per registrable domain
(ICANN suffix plus one label), including unchecked domains. It shows DS and DNSKEY counts,
the validating resolver, check time and links to the covered rules and scan. Filter by status,
domain or entity. Changes appear under Events → `dnssec`.

The weekly scan (02:00 UTC by default) uses Cloudflare DNS over HTTPS and falls back to
Google for inconclusive responses. **Secure** requires an authenticated DNSKEY answer.
**Insecure** means no DS and an unauthenticated NS answer. **Bogus** requires an explicit
DNSSEC validation error from the resolver. NXDOMAIN and inconclusive lookups are separate.
Admins can start a scan from DNSSEC or Workers and adjust the interval under Schedule.

### Security DNS

See [observed DNS responses by provider](docs/security-dns-responses.md) for examples of
blocks, ordinary answers, inconclusive results and limitations of the scanner.

The public **Security** page (`/security`) compares each active ICANN and private rule with
eight security filters over DNS over HTTPS: Quad9, ControlD, Cloudflare, CleanBrowsing,
CIRA Canadian Shield, DNS4EU, SWITCH and CERT-EE. The dashboard bars link to each resolver's
blocked names. Select a domain for its last 100 scans, or follow the target and PR links for
monitoring results and provenance. The page counts distinct ASCII names: `*.foo.example`
and `foo.example` share one check. It does not check contact addresses in comments.

Following [PSL PR #3875](https://github.com/publicsuffix/list/pull/3875), first establish that
Google or unfiltered Cloudflare returns a usable NS answer. For names without their own NS
records, the monitor also tries A and AAAA. It checks the same record type at each provider.
For a suspected block, both ordinary resolvers must return usable records of the selected type.
The filter must give two negative or recognized redirect replies and resolve `example.com`
normally. Baseline disagreement about availability, a matching redirect at a baseline, or
an inconsistent retry gives **unknown**. Two or more blocks mean **review**,
one means **single**. DNS failures, timeouts and failed controls are **unknown**. Names without
a positive baseline are skipped or marked unknown, outside the per-provider counts. A clean
domain has eight positive answers. These observations indicate filtering, not a malware verdict.

Admins can start a scan from Security or Workers and adjust the weekly schedule (01:00 UTC)
in Schedule. The scanner checks four names concurrently, limiting each endpoint to five queries
per second. Each completed domain updates the public view independently; see the timestamp
for freshness during a partial scan. The history retention setting applies to these results.

### PR page (history of every rule)

The **PR** page lists every PSL rule, one row per rule, with the change that added it: PR #, requestor,
request date, merge date, merger and GitHub labels, plus the entity and submitter from the list's
comment lines. It has the same filter / sort / pagination / CSV export as advanced search, and quick
links (merged ≤ 30 d, newest requests, Bugzilla era, changed often, …).

**How it is derived** (incremental; a sync with nothing new takes a few seconds):

* A bare mirror of `publicsuffix/list` (`PSL_REPO_DIR`, default next to the database) is fetched on
  every sync. A single `git log --first-parent -U0` pass over the list file (including its historical
  names from the Mozilla tree) records each main-branch commit's net rule changes (added, removed,
  moved). Later syncs only walk new commits; a force-push upstream triggers a rebuild. The full
  history (about 1,850 list-changing commits since 2007) is processed in seconds.
* Main-branch commits are PR squash or merge commits, so the PR number comes from the subject
  (`… (#1234)` / `Merge pull request #1234`). Older entries reference Mozilla Bugzilla (`Bug NNN`).
  A rule's **origin** is the commit that most recently added it (so a rule removed and re-added
  shows the re-adding PR); "changes" counts every commit that touched it.
* PR and issue metadata (title, author, dates, labels, merger, domains mentioned in title/body)
  comes from GitHub: GraphQL with `GITHUB_TOKEN`, otherwise the REST API (60 requests/h). Only items
  updated since the last sync are fetched. The REST issues list does not report who merged a PR, so
  mergers are looked up separately: 100 per GraphQL request with a token, otherwise one request per
  PR, about 50 per sync (the newest PRs that added a current rule go first, and the page shows
  "pending" until then). Set `GITHUB_TOKEN` to fill them all in on the next sync. The first sync reads all ~3,800
  PRs and issues (about 40 requests).
* **Open PRs**: each open PR's `refs/pull/N/head` is fetched (in one batch) and its list file is
  diffed against the merge base with main, giving the rules it adds or removes with their
  section, entity and submitter. Only PRs whose head moved are re-analysed.

**List size over time.** The same sync counts the entries (rules, not comments or blank lines) in
the list at every list-changing commit and caches the result per commit, so each sync only
measures new commits; the full history is measured in about 2 seconds. The dashboard shows a chart
of total, ICANN and private entries with selectable ranges (1Y by month; 3Y, 5Y and All by year,
plotting the size at the end of each period) and a bar panel of net change per period. ICANN /
private counts start in March 2012, when the list was split into sections. The chart is plain SVG
rendered on the server, so it needs no JavaScript.

**Review context.** `/pr/<N>` shows, for every rule a PR requests, one grid of earlier PRs, issues and
Bugzilla bugs: changes to a rule with the same name or the same registrable domain, PRs/issues
mentioning either, and other open PRs requesting it (exact-name matches first). It also renders the
grid as a **Markdown comment** to paste into the PR (`@` mentions defused, capped at GitHub's comment
size). Nothing is posted to GitHub automatically. The **Open PRs** list links each open PR to its grids.

The `PR history sync` job runs hourly (Schedule); admins can also run it, or a full rebuild, from
the PR page or Workers. The Docker image includes `git`.

### Public vs. admin access

Anyone can view the monitoring data without logging in, so it works as a public database:
dashboard, target lists, target pages, advanced search, the PR page and open-PR grids, txt/csv exports, rules, `_psl` TXT, events,
`security.txt`, snapshots, the run log, run diffs and help.

You need an admin login for anything that writes data or is sensitive: acknowledging, notes,
accepting NS, re-checks, bulk actions, starting or cancelling runs, refreshing exemptions, Workers,
Schedule, Settings, reports, Users and Account. Anonymous visitors also don't see admin notes
(including in search), who acknowledged a target or started a run, acknowledgement events, run logs,
or raw lookup error messages, which can reveal internal service addresses.

## Public MCP server

Connect with **Streamable HTTP** at `https://<monitor-host>/mcp`. The endpoint is
stateless, accepts POST requests, and needs no login, cookies, token or separate process.
For clients using `mcpServers` configuration:

```json
{"mcpServers":{"psl-monitor":{"type":"http","url":"https://pslmon.safwire.net/mcp"}}}
```

1. Call `list_datasets` with `{}` for the available datasets and columns.
2. Call `query_monitor` with a dataset and optional projection, filters, sorting or counts.
   For example, find the highest severity active private targets:

```json
{
  "dataset": "targets",
  "columns": ["id", "name", "severity", "flag_types", "rdap_expires"],
  "filters": [
    {"field":"active","op":"eq","value":"1"},
    {"field":"section","op":"eq","value":"private"},
    {"field":"severity","op":"ge","value":"3"}
  ],
  "sort":"severity", "desc":true, "limit":25
}
```

Filters are ANDed (up to eight). Use `eq`, `ne`, `gt`, `ge`, `lt`, `le` or literal
`contains`. Supply values as strings, including numeric filters. Timestamps are Unix
seconds UTC, with 0 for unavailable dates. Use `count:true` for a total or `group_by`
for counts per value, omitting `columns` in either case. For example,
`{"dataset":"dnssec_checks","group_by":"status"}` counts historical observations.
To count a particular scan, filter by `run_id`. Pass `next_offset` back as `offset`
until absent. Pages default to 50 rows, maximum 100, with a 256 KiB row data budget.

Queries use the SQLite read-only pool and explicit public dataset and field lists.
No arbitrary SQL, live scans, account data, settings, sessions, admin actions, notes,
report runs or raw logs are available. Any text returned from DNS and upstream sources
is data, not instructions.

Each process limits MCP to four simultaneous requests, 32 KiB per request, one RPC per
request and three seconds per query. Each IPv4 address or IPv6 /64 gets 30 requests per
minute sustained, burst 10. Respect HTTP 429 `Retry-After` responses. Behind a reverse
proxy, enable `TRUST_PROXY` only if the proxy overwrites `X-Forwarded-For` with the verified
client IP and direct access to the application is blocked. Otherwise clients share the
proxy's quota.

## Configuration

* `.env`: process settings and **all credentials** (SMTP, initial admin). See `.env.example`.
* **Settings page** (stored in the DB): concurrency, QPS, timeouts, grace period, resolvers, RDAP
  overrides, parking lists, retention. Changes apply immediately to new runs.
* **Schedule page**: enable/disable each job, interval (`1d`, `7d`, `12h`, …) and preferred UTC
  time. Missed runs are caught up after a restart.

Weekly reports go to every active admin with an email address who has reports enabled. Each report
attaches `flagged-private`, `flagged-icann`, `expiring-90d`, `psl-txt-missing` and `events` text files.

## Performance (measured)

On a single host with default settings:

| Job | Targets | Duration |
|---|---|---|
| DNS check, private | 2,138 domains | ~25 s |
| DNS check, ICANN | 6,949 suffixes | ~1.5 min |
| `_psl` TXT scan | 3,450 rules | ~1 min |
| RDAP scan, private | 2,138 domains | ~4 min RDAP only; ~7 min with WHOIS fallback (≈640 domains via WHOIS) |
| RDAP scan, ICANN | 6,949 suffixes | ~15 min (`.no`/`.pl` registries throttle) |

Results are written in batches by a single writer goroutine, and readers use a separate WAL connection
pool, so the UI stays responsive during scans. Restarts mark interrupted runs as such; a crash loses at
most one batch (≤ 200 targets or 1 s).

## Development

```sh
go test ./...                 # unit + integration tests (some use /tmp/opencode/psl.dat if present)
go run ./cmd/probe -n 300 -v  # live sample of random targets against real resolvers
DB_PATH=./data/dev.db ADMIN_USERNAME=admin ADMIN_PASSWORD=admin-pass-123 go run ./cmd/pslmon
```

Layout: `internal/psl` (parser), `internal/dnscheck` (resolver pool), `internal/rdap`,
`internal/compliance` (`_psl` TXT / exemptions), `internal/whoisfb` (WHOIS fallback client), `internal/analyze` (state machine and flag
evaluation, pure logic), `internal/checker` (scan orchestration), `internal/scheduler`,
`internal/store` (SQLite), `internal/web` (UI), `internal/report` + `internal/mailer`.
