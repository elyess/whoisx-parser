# Types & Errors

## Record types

Every parse function returns one member of the discriminated union `ParsedRecord`:

```ts
type ParsedRecord = ParsedDomainRecord | ParsedIpRecord | ParsedAsnRecord;
```

### Shared base (`ParsedRecordBase`)

```ts
interface ParsedRecordBase {
  readonly kind: 'domain' | 'ip' | 'asn';
  readonly protocol: 'rdap' | 'whois';
  readonly status: 'registered' | 'available' | 'reserved' | 'redacted' | 'rate_limited' | 'error' | 'unknown';
  readonly isAvailable: boolean;
  readonly isRateLimited: boolean;
  readonly isPrivacyProtected: boolean;
  readonly dates: ParsedDates;
  readonly contacts: readonly ParsedContact[];
  readonly notices: readonly string[];
  readonly warnings: readonly string[];
  readonly rawFields?: Readonly<Record<string, readonly string[]>>;
}
```

### `ParsedDomainRecord`

Adds `domain`, `unicodeDomain`, `tld`, `registryId`, `registrar`, `statuses` (normalized EPP codes), `rawStatuses`, `nameservers` (with optional `ipv4`/`ipv6` glue IPs), and `dnssec`.

### `ParsedIpRecord`

Adds `range`, `startAddress`, `endAddress`, `ipVersion` (`4 | 6`), `cidrs`, `netName`, `handle`, `parent`, `netType`, `organization`, `orgId`, `country`, `originAsns`, `abuseEmails`, and `description`.

### `ParsedAsnRecord`

Adds `asn` (numeric), `asNumber` (`'AS...'`), `startAutnum`, `endAutnum`, `name`, `handle`, `organization`, `orgId`, `country`, `abuseEmails`, and `description`.

## `ParseError`

```ts
type ParseErrorCode = 'empty_input' | 'invalid_input' | 'invalid_rdap' | 'unsupported_kind';

class ParseError extends Error {
  readonly code: ParseErrorCode;
  toJSON(): Record<string, unknown>;
}

function isParseError(error: unknown): error is ParseError
```
