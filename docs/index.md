---
layout: home

hero:
  name: '@elyessz/whoisx-parser'
  text: 'WHOIS & RDAP parser for TypeScript'
  tagline: Zero-dependency parser turning raw WHOIS text and RFC 9083 RDAP JSON into one typed record shape for domains, IPs, CIDRs, and ASNs.
  actions:
    - theme: brand
      text: Get Started
      link: /guide/getting-started
    - theme: alt
      text: API Reference
      link: /api/
    - theme: alt
      text: whoisx-client ↗
      link: https://elyess.github.io/whoisx-client/

features:
  - title: One shape for WHOIS and RDAP
    details: Parses raw WHOIS text and RFC 9083 RDAP JSON into the same ParsedDomainRecord, ParsedIpRecord, and ParsedAsnRecord types.
  - title: Works directly with whoisx-client
    details: Pass a LookupResult from @elyessz/whoisx-client straight into parse() with zero glue code and no hard runtime dependency.
  - title: Major ccTLDs & all 5 RIRs
    details: Handles ICANN/Verisign, Nominet (.uk), DENIC (.de), JPRS (.jp), AFNIC (.fr), EURid (.eu), .ru, .br, .be, .pl, .kr, plus ARIN, RIPE, APNIC, LACNIC, and AFRINIC.
  - title: Multi-format dates & EPP statuses
    details: Normalizes 15+ WHOIS date formats to ISO-8601 UTC while preserving raw dates and warnings when a registry returns historic text.
  - title: Availability, privacy & rate limits
    details: Classifies registered, available, reserved, redacted, and rate-limited responses accurately (including quirks like DNS Belgium's "NOT AVAILABLE").
  - title: Zero dependencies, runs anywhere
    details: Pure ESM TypeScript with no Node-only APIs, so it runs in Node 18+, Bun, Deno, edge workers, and browsers.
---

## Install

```bash
npm install @elyessz/whoisx-parser
```

```ts
import { lookup } from '@elyessz/whoisx-client';
import { parse } from '@elyessz/whoisx-parser';

const raw = await lookup('example.com');
const record = parse(raw);

if (record.kind === 'domain') {
  console.log(record.domain, record.status, record.dates.expires);
}
```
