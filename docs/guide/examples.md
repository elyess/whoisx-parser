# Examples

## Checking domain availability & expiry

```ts
import { lookupDomain } from '@elyessz/whoisx-client';
import { parseDomain } from '@elyessz/whoisx-parser';

const res = await lookupDomain('example.com');
const domain = parseDomain(res);

if (domain.isAvailable) {
  console.log('Available to register');
} else if (domain.isRateLimited) {
  console.log('WHOIS server rate limited the query');
} else {
  console.log('Registered with:', domain.registrar?.name);
  console.log('Expires:', domain.dates.expires);
  console.log('Statuses:', domain.statuses);
}
```

## Parsing ccTLD responses

Nominet (`.uk`), DENIC (`.de`), JPRS (`.jp`), DNS Belgium (`.be`), TCINET (`.ru`), and Registro.br (`.br`) all map into the same `ParsedDomainRecord` fields:

```ts
import { parseDomain } from '@elyessz/whoisx-parser';

const uk = parseDomain(nominetText, { tld: 'co.uk' });
console.log(uk.domain, uk.dates.created, uk.nameservers);

const jp = parseDomain(jprsText);
console.log(jp.domain, jp.dates.updated); // JST converted to UTC ISO-8601
```

## Extracting abuse contacts from IP / ASN records

Works for both WHOIS (including RIPE/APNIC `% Abuse contact` comment lines) and RDAP `abuse` entities:

```ts
import { lookupIp } from '@elyessz/whoisx-client';
import { parseIp } from '@elyessz/whoisx-parser';

const ip = parseIp(await lookupIp('8.8.8.8'));
console.log(ip.cidrs);       // ['8.8.8.0/24']
console.log(ip.organization); // 'Google LLC'
console.log(ip.abuseEmails); // ['network-abuse@google.com']
console.log(ip.originAsns);  // ['AS15169']
```

## Keeping raw extracted fields

Pass `includeRawFields: true` if you want the lowercased key-value map alongside the normalized fields:

```ts
const record = parseDomain(rawWhoisText, { includeRawFields: true });
console.log(record.rawFields);
```
