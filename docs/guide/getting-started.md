# Getting Started

`whoisx-parser` takes raw WHOIS text, an RFC 9083 RDAP JSON payload, or a `LookupResult` from [`whoisx-client`](https://elyess.github.io/whoisx-client/) and returns a normalized, strongly typed record.

## Requirements

- Pure ESM (`"type": "module"`)
- Zero runtime dependencies (works in Node `>= 18.17`, Bun, Deno, edge workers, and browsers)

## Install

::: code-group

```bash [npm]
npm install whoisx-parser
```

```bash [pnpm]
pnpm add whoisx-parser
```

```bash [yarn]
yarn add whoisx-parser
```

:::

## Basic usage

### Pairing with `whoisx-client`

```ts
import { lookup } from 'whoisx-client';
import { parse } from 'whoisx-parser';

const lookupResult = await lookup('example.com');
const record = parse(lookupResult);

if (record.kind === 'domain') {
  console.log(record.domain);
  console.log(record.status); // 'registered' | 'available' | 'reserved' | ...
  console.log(record.registrar?.name);
  console.log(record.dates.created, record.dates.expires);
  console.log(record.nameservers);
}
```

### Parsing raw WHOIS text

```ts
import { parseWhois, parseDomain, parseIp, parseAsn } from 'whoisx-parser';

// Auto-detects domain vs IP vs ASN
const record = parseWhois(rawText);

// Or narrow directly to one record kind
const domain = parseDomain(rawDomainWhois);
const ip = parseIp(rawArinText);
const asn = parseAsn(rawRipeAsnText);
```

### Parsing RDAP JSON

```ts
import { parseRdap } from 'whoisx-parser';

const record = parseRdap({
  objectClassName: 'domain',
  ldhName: 'example.com',
  status: ['client transfer prohibited'],
  events: [{ eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' }],
});
```

`parseRdap()` also accepts a raw JSON string.
