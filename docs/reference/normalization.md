# Dates, Status & Availability

## Date normalization (`parseWhoisDate`)

Every parsed date is converted to an ISO-8601 UTC string (`YYYY-MM-DDTHH:mm:ss.sssZ`), while the original string is always kept under `dates.raw`.

Handled formats:

- ISO-8601 (`2024-05-12T10:20:30Z`, `2024-05-12T10:20:30+02:00`, `2024-05-12 10:20:30 UTC`)
- Slash and dot dates (`2025/05/31 09:00:00 (JST)`, `2003.01.15 12:30:00`, `2005. 01. 15.`)
- Compact `YYYYMMDD` with optional trailing `#id` (`20010512 #123456`)
- `DD-Mon-YYYY` with optional time (`01-Aug-1996`, `15-Jan-2025 14:30:00 UTC`)
- `Weekday Mon DD YYYY` (`Wed Jan 15 2003`)
- European `DD/MM/YYYY` and `DD.MM.YYYY` (`15/01/2025`)

If a registry sends an unparseable value (such as Nominet's `before Aug-1996`), the ISO field stays `undefined`, the raw text is kept in `dates.raw`, and a message is added to `warnings`.

## EPP & RDAP statuses

`normalizeEppStatus()` strips trailing ICANN EPP URLs (`https://icann.org/epp#...`) and maps RDAP spaced status names (`"client transfer prohibited"`, `"active"`) onto canonical EPP camelCase codes (`"clientTransferProhibited"`, `"ok"`). Original strings remain in `rawStatuses`.

## Availability, rate limits, and privacy

- `isAvailable`: matches 20+ registry "not found" / `Status: free` / `Status: AVAILABLE` patterns while explicitly guarding against `.be`'s `Status: NOT AVAILABLE` (which means registered).
- `isRateLimited`: flags `rate limit`, `quota exceeded`, `too many requests`, `query limit exceeded`, and `please try again later`.
- `isPrivacyProtected`: flags GDPR redaction (`REDACTED FOR PRIVACY`, `Data Protected`, `Statutory Masking Enabled`) and common proxy registrars (`WhoisGuard`, `Domains By Proxy`, `Withheld for Privacy`, `Contact Privacy`).
