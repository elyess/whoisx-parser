# WhoisX & `whoisx-client`

WhoisX keeps networking and parsing in two separate packages, with an optional umbrella package if you want both in one install:

| Package | Repo | Docs | Role |
| --- | --- | --- | --- |
| `whoisx` | [github.com/elyess/whoisx](https://github.com/elyess/whoisx) | [README](https://github.com/elyess/whoisx#readme) | Umbrella package re-exporting both packages (`whoisx`, `whoisx/client`, `whoisx/parser`) plus a combined `whois()` helper. |
| `whoisx-client` | [github.com/elyess/whoisx-client](https://github.com/elyess/whoisx-client) | [elyess.github.io/whoisx-client](https://elyess.github.io/whoisx-client/) | Query normalization, IDN, TLD/RIR server discovery, RDAP/WHOIS transports, referrals, retries, and UTF-8 decoding. |
| `whoisx-parser` | [github.com/elyess/whoisx-parser](https://github.com/elyess/whoisx-parser) | [elyess.github.io/whoisx-parser](https://elyess.github.io/whoisx-parser/) | Pure, zero-dependency parsing of raw WHOIS text and RDAP JSON into typed records. |

## How they fit together

`parse()` accepts `ClientLookupResultLike` by structural typing, so you can pass any `LookupResult` from `whoisx-client` directly:

```ts
import { lookupMany } from 'whoisx-client';
import { parse } from 'whoisx-parser';

const settled = await lookupMany(['example.com', '8.8.8.8', 'AS13335']);

for (const item of settled) {
  if (!item.ok) continue;
  const parsed = parse(item.result);
  console.log(item.query, parsed.kind, parsed.status);
}
```

When `item.result.protocol === 'rdap'` and `item.result.rdap` is present, `parse()` reads the structured RDAP JSON directly instead of re-parsing the formatted text. When `protocol === 'whois'`, it parses `item.result.raw` and carries over `kind`, `tld`, and `source` hints automatically.
