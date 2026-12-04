# Parse Functions

## `parse(input, options?)`

```ts
function parse(input: ParseInput, options?: ParseOptions): ParsedRecord
```

Accepts any of:
- Raw WHOIS text (`string`)
- An RDAP JSON string (`string`)
- An RFC 9083 RDAP object (`RdapInput`)
- A `LookupResult` object from `@elyessz/whoisx-client` (`ClientLookupResultLike`)

Auto-detects protocol (`rdap` vs `whois`) and record kind (`domain`, `ip`, `asn`). Throws `ParseError` on empty or malformed input.

## `parseDomain(input, options?)`

```ts
function parseDomain(
  input: ParseInput,
  options?: Omit<ParseOptions, 'kind'>,
): ParsedDomainRecord
```

Parses `input` as a `ParsedDomainRecord`.

## `parseIp(input, options?)`

```ts
function parseIp(
  input: ParseInput,
  options?: Omit<ParseOptions, 'kind'>,
): ParsedIpRecord
```

Parses `input` as a `ParsedIpRecord`.

## `parseAsn(input, options?)`

```ts
function parseAsn(
  input: ParseInput,
  options?: Omit<ParseOptions, 'kind'>,
): ParsedAsnRecord
```

Parses `input` as a `ParsedAsnRecord`.

## `parseWhois(rawText, options?)`

```ts
function parseWhois(rawText: string, options?: ParseOptions): ParsedRecord
```

Parses raw WHOIS text directly. Auto-detects `domain`, `ip`, or `asn` unless `options.kind` is passed.

## `parseRdap(input, options?)`

```ts
function parseRdap(input: RdapInput | string, options?: ParseOptions): ParsedRecord
```

Parses an RFC 9083 RDAP object or JSON string directly into `ParsedDomainRecord | ParsedIpRecord | ParsedAsnRecord`.

## `ParseOptions`

```ts
interface ParseOptions {
  readonly kind?: 'domain' | 'ip' | 'asn';
  readonly tld?: string;
  readonly source?: string;
  readonly includeRawFields?: boolean;
}
```
