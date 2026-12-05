# Versions & Changelog

`whoisx-parser` uses [Semantic Versioning](https://semver.org/).

## Support matrix

| Version | Runtime | Format | TypeScript | Status |
| --- | --- | --- | --- | --- |
| `0.2.x` | Node `>= 18.17` / Bun / Deno / Web | Pure ESM | `>= 5.0` | Active |
| `0.1.x` | Node `>= 18.17` / Bun / Deno / Web | Pure ESM | `>= 5.0` | Superseded |

## v0.2.2

Parsing improvements and real-world fixture suite.

- Prefer RDAP registrar `rel: 'about'` links over `rel: 'self'` links.
- Extract indented `Admin Contact` and `Technical Contact` sections (such as NIC.it `.it`).
- Ignore bare `http://`/`https://` URLs and IPv6 literals inside indented WHOIS blocks so they don't pollute `rawFields`.
- Add offline real-world fixture tests (`test/real-world.spec.ts`) covering gTLDs, ccTLDs, IPv4, IPv6, and ASNs.

## v0.2.1

Follow-up fix from post-release review.

- Keep WHOIS rate-limit replies that echo only a bare `Domain:` line classified as `rate_limited` while still ignoring rate-limit mentions in legal footers on registered records.

## v0.2.0

Parsing accuracy fixes and cleanup.

- Prevent valid registered domain, IP, and ASN records from being misclassified as `rate_limited` when legal footers mention rate limiting.
- Stop leaking generic RIR `e-mail:` contact fields into `abuseEmails` on IP records, and share RIR date/abuse helpers across IP and ASN parsers.
- Prefer RDAP `'last changed'` over `'last update of rdap database'` regardless of event order.
- Validate ISO-8601 calendar dates through `toIsoUtc` so impossible dates like `2024-02-31T00:00:00Z` return `undefined`.
- Breaking cleanup: removed unread `ParseOptions.source` and unused `'unsupported_kind'` from `ParseErrorCode`.

## v0.1.0

Initial release.

- Unified `parse()`, `parseDomain()`, `parseIp()`, `parseAsn()`, `parseWhois()`, and `parseRdap()` API.
- Direct structural compatibility with `LookupResult` from [whoisx-client](https://github.com/elyess/whoisx-client).
- WHOIS parsers covering ICANN/gTLDs, Nominet (`.uk`), DENIC (`.de`), JPRS (`.jp`), AFNIC (`.fr`), EURid (`.eu`), TCINET (`.ru`), Registro.br (`.br`), DNS Belgium (`.be`), NIC.it, NIC.pl, KRNIC, IIS, CNNIC, auDA, and all 5 RIRs (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC).
- RFC 9083 RDAP & RFC 7095 jCard (`vcardArray`) parser producing the exact same record types.
- Multi-format date normalization, EPP status normalization, availability/rate-limit/privacy detection.
- Zero runtime dependencies, MIT license.
