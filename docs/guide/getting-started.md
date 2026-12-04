# Getting Started

`@elyess/whoisx-parser` takes raw WHOIS text, an RFC 9083 RDAP JSON payload, or a `LookupResult` from [`@elyess/whoisx-client`](https://elyess.github.io/whoisx-client/) and returns a normalized, strongly typed record.

## Requirements

- Pure ESM (`"type": "module"`)
- Zero runtime dependencies (works in Node `>= 18.17`, Bun, Deno, edge workers, and browsers)

## Install

::: code-group

```bash [npm]
npm install @elyess/whoisx-parser
```

```bash [pnpm]
pnpm add @elyess/whoisx-parser
```

```bash [yarn]
yarn add @elyess/whoisx-parser
```

:::

## Basic usage

### Pairing with `@elyess/whoisx-client`

```ts
import { lookup } from '@elyess/whoisx-client';
import { parse } from '@elyess/whoisx-parser';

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
import { parseWhois, parseDomain, parseIp, parseAsn } from '@elyess/whoisx-parser';

// Auto-detects domain vs IP vs ASN
const record = parseWhois(rawText);

// Or narrow directly to one record kind
const domain = parseDomain(rawDomainWhois);
const ip = parseIp(rawArinText);
const asn = parseAsn(rawRipeAsnText);
```

### Parsing RDAP JSON

```ts
import { parseRdap } from '@elyess/whoisx-parser';

const record = parseRdap({
  objectClassName: 'domain',
  ldhName: 'example.com',
  status: ['client transfer prohibited'],
  events: [{ eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' }],
});
```

`parseRdap()` also accepts a raw JSON string.
