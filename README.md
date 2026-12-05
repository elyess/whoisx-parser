# whoisx-parser

[![CI](https://github.com/elyess/whoisx-parser/actions/workflows/ci.yml/badge.svg)](https://github.com/elyess/whoisx-parser/actions/workflows/ci.yml)
[![Docs](https://github.com/elyess/whoisx-parser/actions/workflows/docs.yml/badge.svg)](https://elyess.github.io/whoisx-parser/)
[![npm version](https://img.shields.io/npm/v/whoisx-parser.svg)](https://www.npmjs.com/package/whoisx-parser)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Zero-dependency TypeScript parser for raw WHOIS text and RFC 9083 RDAP JSON. Turns domain, IP network, and ASN responses into one consistent typed shape.

Part of the WhoisX project alongside [whoisx-client](https://github.com/elyess/whoisx-client) and the [whoisx](https://github.com/elyess/whoisx) umbrella package.

[Documentation](https://elyess.github.io/whoisx-parser/)

## What it does

- Parses raw WHOIS text and RFC 9083 RDAP JSON into the same typed record union (`ParsedDomainRecord | ParsedIpRecord | ParsedAsnRecord`).
- Accepts `whoisx-client` `LookupResult` objects directly without needing it as a dependency.
- Handles ICANN / gTLD output plus ccTLD dialects: Nominet (`.uk`), DENIC (`.de`), AFNIC (`.fr`), JPRS (`.jp`), EURid (`.eu`), TCINET (`.ru`), Registro.br (`.br`), DNS Belgium (`.be`), NIC.it (`.it`), NIC.pl (`.pl`), KRNIC (`.kr`), IIS (`.se`), CNNIC (`.cn`), and auDA (`.au`).
- Parses IPv4, IPv6, CIDR, and ASN output from ARIN, RIPE NCC, APNIC, LACNIC, and AFRINIC, including `% Abuse contact` comment lines.
- Normalizes ~15+ WHOIS date formats to ISO-8601 UTC and normalizes EPP/RDAP status strings.
- Detects availability (`isAvailable`), rate limiting (`isRateLimited`), reserved domains, and GDPR/privacy redaction (`isPrivacyProtected`).
- Zero runtime dependencies and no Node-only APIs (works in Node 18+, Bun, Deno, edge workers, and browsers).

## Install

```bash
npm install whoisx-parser
```

Want both the client and parser together with a combined `whois()` helper? Install the umbrella package instead:

```bash
npm install whoisx
```

## Usage

### With `whoisx-client`

```ts
import { lookup } from 'whoisx-client';
import { parse } from 'whoisx-parser';

const response = await lookup('example.com');
const record = parse(response);

if (record.kind === 'domain') {
  console.log(record.domain, record.status);
  console.log(record.registrar?.name, record.dates.expires);
  console.log(record.nameservers.map((ns) => ns.host));
}
```

### Standalone (raw WHOIS text or RDAP JSON)

```ts
import { parse, parseDomain, parseIp, parseAsn, parseRdap } from 'whoisx-parser';

const domain = parseDomain(rawWhoisText);
const ip = parseIp(arinText);
const asn = parseAsn(ripeAsnText);
const fromRdap = parseRdap(rdapJsonObject);
const auto = parse(rawWhoisOrRdapJson);
```

## Docs

- [Getting Started](https://elyess.github.io/whoisx-parser/guide/getting-started)
- [Examples](https://elyess.github.io/whoisx-parser/guide/examples)
- [WhoisX & whoisx-client](https://elyess.github.io/whoisx-parser/guide/ecosystem)
- [API Reference](https://elyess.github.io/whoisx-parser/api/)
- [Supported Registries & Dialects](https://elyess.github.io/whoisx-parser/reference/registries)
- [Versions](https://elyess.github.io/whoisx-parser/versions/)

## Scripts

```bash
npm run typecheck      # tsc --noEmit
npm run lint           # eslint
npm run test           # vitest run
npm run test:coverage  # vitest with coverage thresholds
npm run build          # tsup ESM + .d.ts bundle
npm run docs:dev       # local VitePress server
npm run docs:build     # build GitHub Pages site
```

## License

[MIT](./LICENSE) © 2025-2026 Elyess Zouaghi
