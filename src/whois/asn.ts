import type { ParsedAsnRecord, ParsedContact, ParseOptions } from '../types.js';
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

import { buildRirAbuseContact, extractRirAbuseEmails, extractRirDates } from './rir.js';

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

  const uniqueAbuse = extractRirAbuseEmails(extracted);
  const contacts: ParsedContact[] = [];
  const abuseContact = buildRirAbuseContact(extracted, uniqueAbuse);
  if (abuseContact) {
    contacts.push(abuseContact);
  }

  const dates = extractRirDates(extracted, warnings);

  const hasRecordData = Boolean(asnInfo.asn !== undefined || name || handle || organization);
  const isRateLimited = !hasRecordData && detectRateLimit(rawText);
  const isReserved = detectReserved(rawText);
  const isPrivacyProtected = detectPrivacyProtected(rawText);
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
