# Low-Level Helpers

Individual parser utilities are exported from the package root for custom pipelines.

## WHOIS parsers & tokenizer

```ts
function extractWhoisFields(rawText: string): ExtractedFields
function detectWhoisKind(extracted: ExtractedFields): RecordKind
function parseWhoisDomain(rawText: string, options?: ParseOptions, preExtracted?: ExtractedFields): ParsedDomainRecord
function parseWhoisIp(rawText: string, options?: ParseOptions, preExtracted?: ExtractedFields): ParsedIpRecord
function parseWhoisAsn(rawText: string, options?: ParseOptions, preExtracted?: ExtractedFields): ParsedAsnRecord
```

`extractWhoisFields()` tokenizes ICANN `Key: Value`, JPRS `[Key] Value`, dot-leader `Key....: Value`, indented multi-line blocks (`.uk`, `.eu`, `.be`, `.it`, `.pl`), and `%`/`#`/`>>>` notices.

## jCard / vCard helper

```ts
function parseVcardArray(vcardArray: readonly unknown[] | undefined): ExtractedVcard
```

Extracts `name`, `organization`, `email`, `phone`, `fax`, `street`, `city`, `state`, `postalCode`, and `country` from an RFC 7095 `vcardArray`, handling both structured `adr` arrays and `params.label` fallbacks.

## Date & status helpers

```ts
function parseWhoisDate(raw: string | undefined): string | undefined
function normalizeEppStatus(raw: string): string
function detectAvailability(text: string): boolean
function detectRateLimit(text: string): boolean
function detectReserved(text: string): boolean
function detectPrivacyProtected(text: string): boolean
function isRedactedValue(value: string | undefined): boolean
function dedupeStrings(values: readonly string[]): string[]
```
