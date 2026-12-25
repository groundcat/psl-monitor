# Security DNS: blocked and unblocked responses

**Observed 2026-12-25 UTC** using the eight DNS over HTTPS endpoints in
[`internal/securitydns/security.go`](../internal/securitydns/security.go) at revision
`1d869c5`. These are examples from one network, not permanent signatures or judgments
about the domains. Resolver policies, caches and delegations change. A block on a
shared suffix does not establish that its operator or every subdomain is malicious.

## What came back

**Unblocked comparison for every provider:** all eight returned `NOERROR` for
`example.com` with `elliott.ns.cloudflare.com.` and `hera.ns.cloudflare.com.` for NS,
ordinary IPv4 addresses for A and ordinary IPv6 addresses for AAAA. All eight also
returned usable NS records for `github.io`. Record order varied. The scanner checks
for a usable answer, not an exact match to the baseline records.

The table shows how responses differed from those controls. **Empty** means no
records in the DNS answer section. `AUTHORITY` is the number of records in the
authority section, not the authoritative answer flag.

| Provider | Sample queried | NS response | Address response or qualification |
|---|---|---|---|
| Quad9 | `isitblocked.org`, `forgot.her.name` | `NXDOMAIN`, empty, `AUTHORITY=0` | A and AAAA also returned `NXDOMAIN`. [Quad9 documents](https://docs.quad9.net/FAQs/) the empty authority section as a block indicator. |
| ControlD | `abrdns.com` | `NOERROR`, empty, `AUTHORITY=0` | A returned `0.0.0.0`; AAAA returned `::`. Both are unusable addresses. |
| Cloudflare Security | `abrdns.com`, `malware.testcategory.com` | `REFUSED`, empty | A returned `0.0.0.0`; AAAA returned `::`. For the second name, ordinary NS was empty too, so the positive A baseline is the relevant comparison. |
| CleanBrowsing Security | `from-ia.com` | `NXDOMAIN`, empty, `AUTHORITY=1` | A and AAAA also returned `NXDOMAIN`. The authority count differs from Quad9, so Quad9's rule is not universal. |
| CIRA Canadian Shield Protected | `abrdns.com`, `from-ia.com` | `NOERROR`, empty, `AUTHORITY=0` | Both names returned the same A pair, `75.2.78.236` and `99.83.179.4`, unlike their ordinary answers. Consistent with redirection, not proof of it. AAAA was empty for `abrdns.com`. |
| DNS4EU Protective | `forgot.her.name` | `NOERROR` with `NS 51.15.69.11.` instead of a nameserver hostname | A returned `51.15.69.11` instead of baseline `132.226.118.109`. AAAA returned `2001:bc8:1640:3ffd:dc00:ff:fe4a:3ec9`. The IP-shaped NS is rejected by the scanner. |
| SWITCH | `test.ph.rpz.switch.ch` | `NOERROR` with only `CNAME landingpage.ph.rpz.switch.ch.` | A and AAAA followed the alias to `130.59.170.228` and `2001:620:0:402a::2aa`. This is [SWITCH's firewall test](https://portal.switch.ch/pub/public-dns/). Both ordinary resolvers returned `NXDOMAIN` for all three types, so the normal scan **skips** this test name. |
| CERT-EE | `customer.mythic-beasts.com` | Twice `NOERROR`, empty, `AUTHORITY=1` | **Ambiguous, not a verified policy block.** Ordinary Cloudflare returned two NS records, but Google returned `SERVFAIL`. Both baseline and filtered A answers were empty. An inconsistent delegation can look like a block. |

## How the Security page interprets the evidence

1. For each name, try NS, then A, then AAAA. Use the first type with a usable
   answer from ordinary Cloudflare or Google. Without a positive baseline the
   monitor records `skipped`, or `unknown` if a lookup failed. It does not score
   filtered resolvers for that name.
2. Ask each filtering provider for **only that type**. `NXDOMAIN`, `REFUSED`,
   or `NOERROR` without a usable record are potential blocks. A valid NS must not
   be `.` or an IP literal. A and AAAA must not be unspecified or loopback.
   Additional potential blocks are the complete CIRA IPv4 pair above (either order),
   a single listed DNS4EU or SWITCH address for the requested family, or SWITCH's
   exact landing page CNAME even with a routable address. Matches are specific to
   each provider. Ordinary CDN address differences alone do not count.
3. For a potential block, require **both** ordinary resolvers to return usable
   records for the selected type. If either fails or returns that provider's
   redirect signature, report `unknown`. The second baseline is shared across
   all suspected blocks for the name. The filter must repeat the block and
   resolve `example.com` normally for that type. An inconsistent retry, `SERVFAIL`,
   timeout, HTTP error, malformed reply or failed control gives `unknown`.
4. Two or more blocks mean `review`; one means `single`. With no blocks the
   domain is `clean` only if all eight answered positively. Otherwise it is
   `unknown`. `unchecked` means there is no stored result.

**Limits.** These checks were added after the observations above. New block page
addresses can still look clean, and reused addresses could produce false positives.
Recheck the signatures when providers change their infrastructure. The CERT-EE
example above would now be `unknown` because Google failed the baseline. A positive
NS result does not test filtering of A or AAAA. Historical verdicts are not rewritten.

## Measurement notes

The [Security page](https://pslmon.safwire.net/security) provided candidate names.
The database stores the selected query type and verdicts, not raw replies. The
examples above came from fresh DNS queries, not reconstructed historical packets.
The probes used the scanner's `exchange` helper (HTTPS POST, `application/dns-message`,
five second timeout, DNSSEC option off), queried NS, A and AAAA separately for
comparison and repeated negative responses. The extra address probes are diagnostic;
they are not extra votes. No websites at the queried names were visited.

To recheck the ordinary NS control path, run `LIVE_SECURITY_DNS=1 go test -count=1 -v
./internal/securitydns -run '^TestLiveResolvers$'`. That smoke test prints verdicts
for `com`, `github.io`, `isitblocked.org` and `malware.testcategory.com`, not the
raw records in the table. To compare raw replies,
use the endpoint URLs in the [provider list](../internal/securitydns/security.go),
the same record type at each endpoint, and an ordinary resolver plus `example.com`
as controls. Record the date, response code, answer records and authority count.
