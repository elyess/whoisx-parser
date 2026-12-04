# Versions & Changelog

`@elyessz/whoisx-parser` uses [Semantic Versioning](https://semver.org/).

## Support matrix

| Version | Runtime | Format | TypeScript | Status |
| --- | --- | --- | --- | --- |
| `0.1.x` | Node `>= 18.17` / Bun / Deno / Web | Pure ESM | `>= 5.0` | Active |

## v0.1.0

Initial release.

- Unified `parse()`, `parseDomain()`, `parseIp()`, `parseAsn()`, `parseWhois()`, and `parseRdap()` API.
- Direct structural compatibility with `LookupResult` from [@elyessz/whoisx-client](https://github.com/elyess/whoisx-client).
- WHOIS parsers covering ICANN/gTLDs, Nominet (`.uk`), DENIC (`.de`), JPRS (`.jp`), AFNIC (`.fr`), EURid (`.eu`), TCINET (`.ru`), Registro.br (`.br`), DNS Belgium (`.be`), NIC.it, NIC.pl, KRNIC, IIS, CNNIC, auDA, and all 5 RIRs (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC).
- RFC 9083 RDAP & RFC 7095 jCard (`vcardArray`) parser producing the exact same record types.
- Multi-format date normalization, EPP status normalization, availability/rate-limit/privacy detection.
- Zero runtime dependencies, MIT license.
