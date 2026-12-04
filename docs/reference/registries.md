# Supported Registries & Dialects

WHOIS has no single output format. `@elyessz/whoisx-parser` combines a flexible tokenizer (`extractWhoisFields`) with dialect-aware extractors so both standard ICANN responses and regional ccTLD/RIR quirks parse into the same fields.

## Domain registries

| Registry / TLD | Quirks handled |
| --- | --- |
| ICANN / Verisign / PIR / Identity Digital (`.com`, `.net`, `.org`, `.io`, `.ai`, `.dev`, `.app`, `.xyz`, etc.) | Standard `Key: Value`, EPP status URLs, registrar abuse fields, GDPR `REDACTED FOR PRIVACY`, glue IPs on `Name Server`. |
| Nominet (`.uk`, `.co.uk`, `.org.uk`) | Indented multi-line sections (`Domain name:`, `Registrar: ... [Tag = ...]`, `Relevant dates:`, `Name servers:`), `DD-Mon-YYYY` dates, `before Aug-1996` warnings. |
| DENIC (`.de`) | `Nserver:` with IPv4/IPv6 glue, `Status: connect` vs `Status: free`, ISO offsets (`+02:00`). |
| JPRS (`.jp`, `.co.jp`) | Bracketed keys (`[Domain Name]`, `[Created on]`, `[Expires on]`, `[Last Updated]`, `[Name Server]`), `YYYY/MM/DD HH:mm:ss (JST)`. |
| AFNIC (`.fr`, `.re`, `.pm`, `.tf`, `.wf`, `.yt`) | `domain:`, `nserver:`, `last-update:`, `Expiry Date:`, `DD/MM/YYYY` dates. |
| EURid (`.eu`) | Indented `Registrar:` and `Name servers:` blocks, `Status: AVAILABLE`. |
| TCINET (`.ru`, `.su`, `.рф`) | Comma-separated `state: REGISTERED, DELEGATED, VERIFIED`, `paid-till:`. |
| Registro.br (`.br`) | Compact `YYYYMMDD #id` dates (`created: 20010512 #123456`), `owner:`, `changed:`, `expires:`. |
| DNS Belgium (`.be`) | `Status: NOT AVAILABLE` (= registered, not misclassified as available), `Wed Jan 15 2003` dates, indented `Registrar:` / `Nameservers:`. |
| NIC.it (`.it`), NIC.pl (`.pl`), IIS (`.se`), KRNIC (`.kr`), CNNIC (`.cn`), auDA (`.au`) | Uncoloned headers, inline+indented `nameservers:`, dot-separated dates (`2005. 01. 15.`), `ROID`, `Sponsoring Registrar`. |

## Regional Internet Registries (IP & ASN)

- **ARIN**: `NetRange`, `CIDR`, `NetName`, `NetHandle`, `OriginAS`, `OrgName`, `OrgAbuseEmail`, `ASNumber`, `ASName`, `RegDate`, `Updated`.
- **RIPE NCC / APNIC / AFRINIC / LACNIC**: `inetnum`, `inet6num`, `route`, `route6`, `aut-num`, `as-name`, `descr`, `country`, `abuse-mailbox`, `% Abuse contact for ... is '...'` comment extraction, `created`, `last-modified`.

## RFC 9083 RDAP

Any standards-compliant RDAP JSON object (`domain`, `ip network`, `autnum`), including RFC 7095 jCard (`vcardArray`), nested registrar abuse entities, `publicIds`, `cidr0_cidrs`, `secureDNS`, and `events`.
