import type { ParsedAsnRecord, ParsedContact, ParsedDates, ParseOptions } from '../types.js';
import { parseWhoisDate } from '../util/dates.js';
import {
  allFields,
  dedupeStrings,
  extractWhoisFields,
  fieldsToRecord,
  firstField,
  type ExtractedFields,
} from '../util/fields.js';
import {
  classifyRegistrationStatus,
  detectAvailability,
  detectPrivacyProtected,
  detectRateLimit,
  detectReserved,
} from '../util/status.js';

const EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;

function parseAsnField(raw: string | undefined): {
  asn?: number;
  asNumber?: string;
  startAutnum?: number;
  endAutnum?: number;
} {
  if (!raw) return {};
  const rangeMatch = /(?:AS)?(\d{1,10})\s*-\s*(?:AS)?(\d{1,10})/i.exec(raw);
  if (rangeMatch?.[1] && rangeMatch[2]) {
    const start = Number(rangeMatch[1]);
    const end = Number(rangeMatch[2]);
    return { asn: start, asNumber: `AS${start}`, startAutnum: start, endAutnum: end };
  }
  const singleMatch = /(?:AS)?(\d{1,10})/i.exec(raw);
  if (singleMatch?.[1]) {
    const num = Number(singleMatch[1]);
    return { asn: num, asNumber: `AS${num}`, startAutnum: num, endAutnum: num };
  }
  return {};
}

function extractAsnDates(extracted: ExtractedFields, warnings: string[]): ParsedDates {
  const raw: Record<string, string> = {};
  const createdRaw = firstField(extracted.fields, ['regdate', 'created']);
  const updatedRaw = firstField(extracted.fields, ['updated', 'last-modified', 'changed']);

  if (createdRaw) raw['created'] = createdRaw;
  if (updatedRaw) raw['updated'] = updatedRaw;

  const created = parseWhoisDate(createdRaw);
  const updated = parseWhoisDate(updatedRaw);

  if (createdRaw && !created) warnings.push(`Unparseable created date: ${createdRaw}`);
  if (updatedRaw && !updated) warnings.push(`Unparseable updated date: ${updatedRaw}`);

  return {
    ...(created !== undefined && { created }),
    ...(updated !== undefined && { updated }),
    raw,
  };
}

/** Parses raw ASN WHOIS text from ARIN, RIPE, APNIC, LACNIC, or AFRINIC. */
export function parseWhoisAsn(
  rawText: string,
  options: ParseOptions = {},
  preExtracted?: ExtractedFields,
): ParsedAsnRecord {
  const extracted = preExtracted ?? extractWhoisFields(rawText);
  const warnings: string[] = [];

  const asnRaw = firstField(extracted.fields, ['asnumber', 'aut-num']);
  const asnInfo = parseAsnField(asnRaw);

  const name = firstField(extracted.fields, ['asname', 'as-name']);
  const handle = firstField(extracted.fields, ['ashandle', 'nic-hdl']);
  const organization = firstField(extracted.fields, [
    'orgname',
    'organization',
    'owner',
    'org-name',
  ]);
  const orgId = firstField(extracted.fields, ['orgid', 'organisation', 'ownerid']);
  const country = firstField(extracted.fields, ['country']);
  const description = dedupeStrings(allFields(extracted.fields, ['descr', 'comment']));

  const abuseEmails: string[] = [];
  for (const val of allFields(extracted.fields, ['orgabuseemail', 'abuse-mailbox'])) {
    const found = val.match(EMAIL_RE);
    if (found) abuseEmails.push(...found);
  }
  for (const notice of extracted.notices) {
    if (/abuse/i.test(notice)) {
      const found = notice.match(EMAIL_RE);
      if (found) abuseEmails.push(...found);
    }
  }
  const uniqueAbuse = dedupeStrings(abuseEmails);

  const contacts: ParsedContact[] = [];
  if (uniqueAbuse.length > 0) {
    const abuseName = firstField(extracted.fields, ['orgabusename', 'abuse-c']);
    const abusePhone = firstField(extracted.fields, ['orgabusephone']);
    contacts.push({
      role: 'abuse',
      ...(abuseName !== undefined && { name: abuseName }),
      ...(uniqueAbuse[0] !== undefined && { email: uniqueAbuse[0] }),
      ...(abusePhone !== undefined && { phone: abusePhone }),
      isRedacted: false,
    });
  }

  const dates = extractAsnDates(extracted, warnings);

  const isRateLimited = detectRateLimit(rawText);
  const isReserved = detectReserved(rawText);
  const isPrivacyProtected = detectPrivacyProtected(rawText);
  const hasRecordData = Boolean(asnInfo.asn !== undefined || name || handle || organization);
  const isAvailable = !isRateLimited && !isReserved && !hasRecordData && detectAvailability(rawText);

  const status = classifyRegistrationStatus({
    isAvailable,
    isRateLimited,
    isReserved,
    hasRecordData,
    isPrivacyProtected,
  });

  return {
    kind: 'asn',
    protocol: 'whois',
    status,
    isAvailable,
    isRateLimited,
    isPrivacyProtected,
    ...(asnInfo.asn !== undefined && { asn: asnInfo.asn }),
    ...(asnInfo.asNumber !== undefined && { asNumber: asnInfo.asNumber }),
    ...(asnInfo.startAutnum !== undefined && { startAutnum: asnInfo.startAutnum }),
    ...(asnInfo.endAutnum !== undefined && { endAutnum: asnInfo.endAutnum }),
    ...(name !== undefined && { name }),
    ...(handle !== undefined && { handle }),
    ...(organization !== undefined && { organization }),
    ...(orgId !== undefined && { orgId }),
    ...(country !== undefined && { country: country.toUpperCase() }),
    abuseEmails: uniqueAbuse,
    description,
    dates,
    contacts,
    notices: extracted.notices,
    warnings,
    ...(options.includeRawFields && { rawFields: fieldsToRecord(extracted.fields) }),
  };
}
