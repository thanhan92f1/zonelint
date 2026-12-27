# zonelint

[![CI](https://github.com/thanhan92f1/zonelint/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/zonelint/actions/workflows/ci.yml)

Catch mistakes in DNS zone files before they reach a name server: CNAMEs
next to other records, MX/NS pointing at aliases or IP addresses, the
classic missing trailing dot, missing glue, dangling in-zone targets,
duplicate SPF or DMARC records and SOA timers that will bite you later.

```console
$ zonelint db.example.com
db.example.com: error: www.example.com. CNAME [cname-and-other-data] CNAME cannot coexist with other records (TXT) at the same name (RFC 1034 section 3.6.2)
db.example.com: error: example.com. TXT [multiple-spf] 2 SPF policies at the same name; receivers treat this as a permanent error (RFC 7208 section 3.2)
db.example.com: warning: example.com. MX [missing-trailing-dot] MX target mail.example.com.example.com. repeats the origin; did you forget the trailing dot after mail.example.com?
```

## Why

`named-checkzone` and `kzonecheck` tell you whether a zone *loads*. Many
real outages come from zones that load fine but are wrong: a `mail.example.com`
without the final dot silently becomes `mail.example.com.example.com.`, an
MX pointing at a CNAME breaks some mail servers, a second `v=spf1` TXT
record makes SPF fail everywhere, an in-bailiwick delegation without glue
cannot be resolved. zonelint looks for exactly these semantic problems and
explains each one with the RFC that applies.

It is a single static binary with no runtime dependencies, so it fits in a
pre-commit hook or a CI job for zones kept in Git (OctoDNS/DNSControl
exports, BIND/NSD/Knot master files, PowerDNS zone dumps).

## Install

Download a binary from the [releases page](https://github.com/thanhan92f1/zonelint/releases)
(Linux, macOS, Windows, FreeBSD) and verify it with `SHA256SUMS`, or:

```sh
go install github.com/thanhan92f1/zonelint/cmd/zonelint@latest
```

## Usage

```sh
zonelint db.example.com                 # origin guessed from the file name
zonelint -origin example.com zone.txt   # explicit origin
zonelint zones/*.zone                   # several zones (named after the zone)
dig @ns1.example.com example.com AXFR | zonelint -origin example.com -
zonelint -json -strict example.com.zone # JSON, fail on warnings too
```

The origin is guessed from names like `example.com.zone`, `example.com.db`,
`db.example.com` or `example.com`; otherwise pass `-origin`.

Exit status: `0` no errors (warnings allowed unless `-strict`), `1`
problems found, `2` usage, read or parse errors. `$INCLUDE` is refused.

## Checks

| Code | Severity | Problem |
| --- | --- | --- |
| `missing-soa`, `multiple-soa`, `soa-not-at-apex` | error | SOA must exist exactly once, at the apex. |
| `missing-ns` | error | The apex has no NS records. |
| `single-ns` | warning | Only one name server (RFC 2182 asks for at least two). |
| `cname-at-apex` | error | CNAME at the zone apex. |
| `cname-and-other-data` | error | CNAME plus other records at one name (RFC 1034 3.6.2). |
| `multiple-cname` | error | More than one CNAME at one name. |
| `target-is-cname` | error | MX, NS or SRV pointing at a CNAME (RFC 2181 10.3, RFC 2782). |
| `target-is-address` | error | MX, NS, CNAME or SRV target that is an IP address. |
| `missing-trailing-dot` | warning | Target repeats the origin or ends in a TLD before the origin. |
| `dangling-target` | warning / error | In-zone target without A/AAAA (error for apex NS). |
| `missing-glue` | error | In-bailiwick name server of a delegation without A/AAAA glue. |
| `occluded` | warning | Data below a delegation point that will never be served. |
| `null-mx-with-others` | error | Null MX (`MX 0 .`) combined with other MX records (RFC 7505). |
| `root-target` | error | Target `.` for a type where that means nothing. |
| `ttl-mismatch` | warning | Different TTLs inside one RRset (RFC 2181 5.2). |
| `duplicate-record` | warning | The same record twice. |
| `multiple-spf` | error | More than one `v=spf1` TXT at a name (RFC 7208 3.2). |
| `spf-rr-type` | warning | Obsolete SPF record type 99. |
| `dmarc-syntax`, `multiple-dmarc` | error | `_dmarc` TXT not starting with `v=DMARC1`, or more than one. |
| `caa-tag`, `caa-flag` | warning / error | Unknown CAA tag (error when marked critical), odd flags. |
| `soa-refresh`, `soa-retry`, `soa-expire`, `soa-minimum` | warning / error | SOA timers outside common recommendations (RFC 1912, RFC 2308). |
| `soa-mbox` | warning / error | Responsible mailbox without a domain, or written with `@`. |
| `soa-serial` | warning | Date-style serial with an impossible date, or dated in the future. |
| `out-of-zone` | error | Owner name outside the zone. |

## Limitations

* zonelint does not query the network. It cannot tell whether an
  out-of-zone target exists, whether the parent's NS set matches, or whether
  DNSSEC signatures are valid.
* The missing-trailing-dot heuristic can flag legitimate names such as
  `shop.vn.example.com` (a label equal to a TLD just before the origin).
* Records are reported by owner name and type; the underlying parser does
  not expose line numbers.
* `$INCLUDE` directives are rejected on purpose; lint included files
  separately.

## License

MIT, see [LICENSE](LICENSE).
