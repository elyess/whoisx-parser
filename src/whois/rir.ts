import type { ParsedContact, ParsedDates } from '../types.js';
import { parseWhoisDate } from '../util/dates.js';
import { allFields, dedupeStrings, firstField, type ExtractedFields } from '../util/fields.js';

const EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;

export function extractRirAbuseEmails(extracted: ExtractedFields): string[] {
  const emails: string[] = [];

  for (const val of allFields(extracted.fields, [
    'orgabuseemail',
    'abuse-mailbox',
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

export function buildRirAbuseContact(
  extracted: ExtractedFields,
  abuseEmails: readonly string[],
): ParsedContact | undefined {
  if (abuseEmails.length === 0) return undefined;
  const abuseName = firstField(extracted.fields, ['orgabusename', 'abuse-c']);
  const abusePhone = firstField(extracted.fields, ['orgabusephone']);
  return {
    role: 'abuse',
    ...(abuseName !== undefined && { name: abuseName }),
    ...(abuseEmails[0] !== undefined && { email: abuseEmails[0] }),
    ...(abusePhone !== undefined && { phone: abusePhone }),
    isRedacted: false,
  };
}

export function extractRirDates(extracted: ExtractedFields, warnings: string[]): ParsedDates {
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
