import type { ParsedContact, ParsedDates, ParsedIpRecord, ParseOptions } from '../types.js';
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
const CIDR_RE = /(?:[0-9a-f:.]+)\/\d{1,3}/gi;
const ASN_TOKEN_RE = /\bAS(\d{1,10})\b/gi;

function parseRange(range: string | undefined): {
  startAddress?: string;
  endAddress?: string;
  ipVersion?: 4 | 6;
} {
  if (!range) return {};
  const parts = range.split(/\s+-\s+/);
  if (parts.length === 2 && parts[0] && parts[1]) {
    const startAddress = parts[0].trim();
    const endAddress = parts[1].trim();
    const ipVersion: 4 | 6 = startAddress.includes(':') ? 6 : 4;
    return { startAddress, endAddress, ipVersion };
  }
  if (range.includes('/')) {
    const ipVersion: 4 | 6 = range.includes(':') ? 6 : 4;
    return { ipVersion };
  }
  return {};
}

function extractAbuseEmails(extracted: ExtractedFields): string[] {
  const emails: string[] = [];

  for (const val of allFields(extracted.fields, [
    'orgabuseemail',
    'abuse-mailbox',
    'e-mail',
    'abuse email',
  ])) {
    const found = val.match(EMAIL_RE);
    if (found) emails.push(...found);
  }

  // RIPE/APNIC often include "% Abuse contact for '1.0.0.0 - 1.255.255.255' is 'abuse@example.net'"
  for (const notice of extracted.notices) {
    if (/abuse/i.test(notice)) {
      const found = notice.match(EMAIL_RE);
      if (found) emails.push(...found);
    }
  }

  return dedupeStrings(emails);
}

function extractIpDates(extracted: ExtractedFields, warnings: string[]): ParsedDates {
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

/** Parses raw IP network WHOIS text from ARIN, RIPE, APNIC, LACNIC, or AFRINIC. */
export function parseWhoisIp(
  rawText: string,
  options: ParseOptions = {},
  preExtracted?: ExtractedFields,
): ParsedIpRecord {
  const extracted = preExtracted ?? extractWhoisFields(rawText);
  const warnings: string[] = [];

  const range = firstField(extracted.fields, ['netrange', 'inetnum', 'inet6num']);
  const rangeInfo = parseRange(range);

  const cidrFields = allFields(extracted.fields, ['cidr', 'route', 'route6', 'inet6num']);
  const cidrs = dedupeStrings(
    cidrFields.flatMap((val) => val.match(CIDR_RE) ?? []),
  );

  const ipVersion: 4 | 6 | undefined =
    rangeInfo.ipVersion ?? (cidrs[0] ? (cidrs[0].includes(':') ? 6 : 4) : undefined);

  const netName = firstField(extracted.fields, ['netname']);
  const handle = firstField(extracted.fields, ['nethandle', 'nic-hdl']);
  const parent = firstField(extracted.fields, ['parent']);
  const netType = firstField(extracted.fields, ['nettype', 'status']);
  const organization = firstField(extracted.fields, [
    'orgname',
    'organization',
    'owner',
    'org-name',
    'custname',
  ]);
  const orgId = firstField(extracted.fields, ['orgid', 'organisation', 'ownerid']);
  const country = firstField(extracted.fields, ['country']);
  const description = dedupeStrings(allFields(extracted.fields, ['descr', 'comment']));

  const originRaw = allFields(extracted.fields, ['originas', 'origin', 'aut-num']);
  const originAsns = dedupeStrings(
    originRaw.flatMap((val) => {
      const matches = [...val.matchAll(ASN_TOKEN_RE)];
      return matches.map((m) => `AS${m[1]}`);
    }),
  );

  const abuseEmails = extractAbuseEmails(extracted);
  const dates = extractIpDates(extracted, warnings);

  const contacts: ParsedContact[] = [];
  if (abuseEmails.length > 0) {
    const abuseName = firstField(extracted.fields, ['orgabusename', 'abuse-c']);
    const abusePhone = firstField(extracted.fields, ['orgabusephone']);
    contacts.push({
      role: 'abuse',
      ...(abuseName !== undefined && { name: abuseName }),
      ...(abuseEmails[0] !== undefined && { email: abuseEmails[0] }),
      ...(abusePhone !== undefined && { phone: abusePhone }),
      isRedacted: false,
    });
  }

  const techEmail = firstField(extracted.fields, ['orgtechemail']);
  const techName = firstField(extracted.fields, ['orgtechname', 'tech-c']);
  if (techEmail || techName) {
    const techPhone = firstField(extracted.fields, ['orgtechphone']);
    contacts.push({
      role: 'tech',
      ...(techName !== undefined && { name: techName }),
      ...(techEmail !== undefined && { email: techEmail }),
      ...(techPhone !== undefined && { phone: techPhone }),
      isRedacted: false,
    });
  }

  const isRateLimited = detectRateLimit(rawText);
  const isReserved = detectReserved(rawText);
  const isPrivacyProtected = detectPrivacyProtected(rawText);
  const hasRecordData = Boolean(range || cidrs.length > 0 || netName || handle || organization);
  const isAvailable = !isRateLimited && !isReserved && !hasRecordData && detectAvailability(rawText);

  const status = classifyRegistrationStatus({
    isAvailable,
    isRateLimited,
    isReserved,
    hasRecordData,
    isPrivacyProtected,
  });

  return {
    kind: 'ip',
    protocol: 'whois',
    status,
    isAvailable,
    isRateLimited,
    isPrivacyProtected,
    ...(range !== undefined && { range }),
    ...(rangeInfo.startAddress !== undefined && { startAddress: rangeInfo.startAddress }),
    ...(rangeInfo.endAddress !== undefined && { endAddress: rangeInfo.endAddress }),
    ...(ipVersion !== undefined && { ipVersion }),
    cidrs,
    ...(netName !== undefined && { netName }),
    ...(handle !== undefined && { handle }),
    ...(parent !== undefined && { parent }),
    ...(netType !== undefined && { netType }),
    ...(organization !== undefined && { organization }),
    ...(orgId !== undefined && { orgId }),
    ...(country !== undefined && { country: country.toUpperCase() }),
    originAsns,
    abuseEmails,
    description,
    dates,
    contacts,
    notices: extracted.notices,
    warnings,
    ...(options.includeRawFields && { rawFields: fieldsToRecord(extracted.fields) }),
  };
}
