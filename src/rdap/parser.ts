import { ParseError } from '../errors.js';
import type {
  ContactRole,
  ParsedAsnRecord,
  ParsedContact,
  ParsedDates,
  ParsedDnssec,
  ParsedDomainRecord,
  ParsedIpRecord,
  ParsedNameserver,
  ParsedRecord,
  ParsedRegistrar,
  ParseOptions,
  RdapEntityInput,
  RdapInput,
  RecordKind,
} from '../types.js';
import { parseWhoisDate } from '../util/dates.js';
import { dedupeStrings } from '../util/fields.js';
import { isRedactedValue, normalizeEppStatus } from '../util/status.js';

import { parseVcardArray } from './vcard.js';

function mapRdapRole(role: string): ContactRole {
  switch (role.toLowerCase()) {
    case 'registrant':
      return 'registrant';
    case 'administrative':
      return 'admin';
    case 'technical':
      return 'tech';
    case 'billing':
      return 'billing';
    case 'abuse':
      return 'abuse';
    case 'registrar':
      return 'registrar';
    default:
      return 'other';
  }
}

function collectContacts(
  entities: readonly RdapEntityInput[] | undefined,
  out: ParsedContact[],
): void {
  if (!entities) return;
  for (const entity of entities) {
    const vcard = parseVcardArray(entity.vcardArray);
    const roles = entity.roles && entity.roles.length > 0 ? entity.roles : ['other'];
    const isRedacted = [
      entity.handle,
      vcard.name,
      vcard.organization,
      vcard.email,
      vcard.phone,
      ...(vcard.street ?? []),
    ].some((v) => isRedactedValue(v));

    const hasContactFields = Boolean(
      entity.handle ||
        vcard.name ||
        vcard.organization ||
        vcard.email ||
        vcard.phone ||
        vcard.fax ||
        vcard.street ||
        vcard.city ||
        vcard.state ||
        vcard.postalCode ||
        vcard.country,
    );

    if (hasContactFields) {
      for (const rawRole of roles) {
        const role = mapRdapRole(rawRole);
        if (role === 'registrar') continue;
        out.push({
          role,
          ...(entity.handle !== undefined && { handle: entity.handle }),
          ...(vcard.name !== undefined && { name: vcard.name }),
          ...(vcard.organization !== undefined && { organization: vcard.organization }),
          ...(vcard.email !== undefined && { email: vcard.email }),
          ...(vcard.phone !== undefined && { phone: vcard.phone }),
          ...(vcard.fax !== undefined && { fax: vcard.fax }),
          ...(vcard.street !== undefined && { street: vcard.street }),
          ...(vcard.city !== undefined && { city: vcard.city }),
          ...(vcard.state !== undefined && { state: vcard.state }),
          ...(vcard.postalCode !== undefined && { postalCode: vcard.postalCode }),
          ...(vcard.country !== undefined && { country: vcard.country }),
          isRedacted,
        });
      }
    }

    if (entity.entities) {
      collectContacts(entity.entities, out);
    }
  }
}

function extractRdapRegistrar(
  entities: readonly RdapEntityInput[] | undefined,
): ParsedRegistrar | undefined {
  if (!entities) return undefined;
  const regEntity = entities.find((e) =>
    e.roles?.some((r) => r.toLowerCase() === 'registrar'),
  );
  if (!regEntity) return undefined;

  const vcard = parseVcardArray(regEntity.vcardArray);
  const name = vcard.name ?? vcard.organization ?? regEntity.handle;
  const ianaId = regEntity.publicIds?.find((p) =>
    p.type?.toLowerCase().includes('iana registrar'),
  )?.identifier;
  const url = (
    regEntity.links?.find((l) => l.rel === 'about') ??
    regEntity.links?.find((l) => l.rel === 'self')
  )?.href;

  const abuseChild = regEntity.entities?.find((e) =>
    e.roles?.some((r) => r.toLowerCase() === 'abuse'),
  );
  const abuseVcard = parseVcardArray(abuseChild?.vcardArray);

  if (!name && !ianaId && !url && !abuseVcard.email && !abuseVcard.phone) {
    return undefined;
  }

  return {
    ...(name !== undefined && { name }),
    ...(ianaId !== undefined && { ianaId }),
    ...(url !== undefined && { url }),
    ...(abuseVcard.email !== undefined && { abuseEmail: abuseVcard.email }),
    ...(abuseVcard.phone !== undefined && { abusePhone: abuseVcard.phone }),
  };
}

function extractRdapDates(rdap: RdapInput, warnings: string[]): ParsedDates {
  const raw: Record<string, string> = {};
  let createdRaw: string | undefined;
  let lastChangedRaw: string | undefined;
  let dbUpdatedRaw: string | undefined;
  let expiresRaw: string | undefined;
  let transferredRaw: string | undefined;

  for (const ev of rdap.events ?? []) {
    const action = ev.eventAction?.toLowerCase().trim();
    const date = ev.eventDate?.trim();
    if (!action || !date) continue;

    if (action === 'registration' && !createdRaw) createdRaw = date;
    else if (action === 'last changed' && !lastChangedRaw) lastChangedRaw = date;
    else if (action === 'last update of rdap database' && !dbUpdatedRaw) dbUpdatedRaw = date;
    else if (action === 'expiration' && !expiresRaw) expiresRaw = date;
    else if (action === 'transfer' && !transferredRaw) transferredRaw = date;
  }

  const updatedRaw = lastChangedRaw ?? dbUpdatedRaw;

  if (createdRaw) raw['created'] = createdRaw;
  if (updatedRaw) raw['updated'] = updatedRaw;
  if (expiresRaw) raw['expires'] = expiresRaw;
  if (transferredRaw) raw['transferred'] = transferredRaw;

  const created = parseWhoisDate(createdRaw);
  const updated = parseWhoisDate(updatedRaw);
  const expires = parseWhoisDate(expiresRaw);
  const transferred = parseWhoisDate(transferredRaw);

  if (createdRaw && !created) warnings.push(`Unparseable RDAP created date: ${createdRaw}`);
  if (updatedRaw && !updated) warnings.push(`Unparseable RDAP updated date: ${updatedRaw}`);
  if (expiresRaw && !expires) warnings.push(`Unparseable RDAP expiry date: ${expiresRaw}`);

  return {
    ...(created !== undefined && { created }),
    ...(updated !== undefined && { updated }),
    ...(expires !== undefined && { expires }),
    ...(transferred !== undefined && { transferred }),
    raw,
  };
}

function extractRdapNotices(rdap: RdapInput): string[] {
  const notices: string[] = [];
  for (const item of [...(rdap.notices ?? []), ...(rdap.remarks ?? [])]) {
    if (item.title) notices.push(item.title.trim());
    for (const line of item.description ?? []) {
      const trimmed = line.trim();
      if (trimmed) notices.push(trimmed);
    }
  }
  return dedupeStrings(notices);
}

function inferRdapKind(rdap: RdapInput, forced?: RecordKind): RecordKind {
  if (forced) return forced;
  const cls = rdap.objectClassName?.toLowerCase().trim();
  if (cls === 'domain') return 'domain';
  if (cls === 'ip network') return 'ip';
  if (cls === 'autnum') return 'asn';

  if (rdap.startAddress || rdap.endAddress || rdap.cidr0_cidrs) return 'ip';
  if (rdap.startAutnum !== undefined || rdap.endAutnum !== undefined) return 'asn';
  if (rdap.ldhName || rdap.unicodeName || rdap.nameservers) return 'domain';

  throw new ParseError(
    'invalid_rdap',
    `Unable to determine RDAP object kind from objectClassName: ${String(rdap.objectClassName)}`,
  );
}

function parseRdapDomain(
  rdap: RdapInput,
  options: ParseOptions,
  dates: ParsedDates,
  contacts: readonly ParsedContact[],
  notices: readonly string[],
  warnings: readonly string[],
): ParsedDomainRecord {
  const domain = rdap.ldhName?.trim().toLowerCase().replace(/\.+$/, '');
  const unicodeDomain = rdap.unicodeName?.trim().toLowerCase().replace(/\.+$/, '');
  const tld =
    options.tld?.trim().toLowerCase().replace(/^\.+|\.+$/g, '') ??
    (domain && domain.includes('.') ? domain.split('.').pop() : undefined);

  const registrar = extractRdapRegistrar(rdap.entities);
  const rawStatuses = dedupeStrings(rdap.status ?? []);
  const statuses = dedupeStrings(rawStatuses.map(normalizeEppStatus));

  const nameservers: ParsedNameserver[] = (rdap.nameservers ?? [])
    .map((ns) => {
      const host = (ns.ldhName ?? ns.unicodeName)?.trim().toLowerCase().replace(/\.+$/, '');
      if (!host) return undefined;
      return {
        host,
        ...(ns.ipAddresses?.v4 && ns.ipAddresses.v4.length > 0 && { ipv4: ns.ipAddresses.v4 }),
        ...(ns.ipAddresses?.v6 && ns.ipAddresses.v6.length > 0 && { ipv6: ns.ipAddresses.v6 }),
      };
    })
    .filter((ns): ns is ParsedNameserver => ns !== undefined)
    .sort((a, b) => a.host.localeCompare(b.host));

  let dnssec: ParsedDnssec | undefined;
  if (rdap.secureDNS) {
    const signed = Boolean(rdap.secureDNS.delegationSigned ?? rdap.secureDNS.zoneSigned);
    dnssec = {
      signed,
      raw: signed ? 'signedDelegation' : 'unsigned',
    };
  }

  const isPrivacyProtected =
    contacts.some((c) => c.isRedacted) ||
    notices.some((n) => /redacted/i.test(n));

  return {
    kind: 'domain',
    protocol: 'rdap',
    status: 'registered',
    isAvailable: false,
    isRateLimited: false,
    isPrivacyProtected,
    ...(domain !== undefined && { domain }),
    ...(unicodeDomain !== undefined && unicodeDomain !== domain && { unicodeDomain }),
    ...(tld !== undefined && { tld }),
    ...(rdap.handle !== undefined && { registryId: rdap.handle }),
    ...(registrar !== undefined && { registrar }),
    statuses,
    rawStatuses,
    nameservers,
    dates,
    ...(dnssec !== undefined && { dnssec }),
    contacts,
    notices,
    warnings,
  };
}

function extractRdapRirMetadata(
  rdap: RdapInput,
  contacts: readonly ParsedContact[],
): {
  readonly organization?: string;
  readonly orgId?: string;
  readonly abuseEmails: readonly string[];
  readonly description: readonly string[];
} {
  const primaryOrg =
    contacts.find((c) => c.role === 'registrant') ??
    contacts.find((c) => c.role === 'admin') ??
    contacts[0];
  const organization = primaryOrg?.organization ?? primaryOrg?.name;

  const abuseEmails = dedupeStrings(
    contacts
      .filter((c) => c.role === 'abuse' && c.email)
      .map((c) => c.email as string),
  );

  const description = dedupeStrings(
    (rdap.remarks ?? []).flatMap((r) => r.description ?? []),
  );

  return {
    ...(organization !== undefined && { organization }),
    ...(primaryOrg?.handle !== undefined && { orgId: primaryOrg.handle }),
    abuseEmails,
    description,
  };
}

function parseRdapIp(
  rdap: RdapInput,
  dates: ParsedDates,
  contacts: readonly ParsedContact[],
  notices: readonly string[],
  warnings: readonly string[],
): ParsedIpRecord {
  const startAddress = rdap.startAddress?.trim();
  const endAddress = rdap.endAddress?.trim();
  const range = startAddress && endAddress ? `${startAddress} - ${endAddress}` : undefined;

  const ipVersion: 4 | 6 | undefined =
    rdap.ipVersion?.toLowerCase() === 'v6' || startAddress?.includes(':')
      ? 6
      : rdap.ipVersion?.toLowerCase() === 'v4' || startAddress
        ? 4
        : undefined;

  const cidrs = dedupeStrings(
    (rdap.cidr0_cidrs ?? [])
      .map((c) => {
        const prefix = c.v4prefix ?? c.v6prefix;
        return prefix && c.length !== undefined ? `${prefix}/${c.length}` : '';
      })
      .filter(Boolean),
  );

  const { organization, orgId, abuseEmails, description } = extractRdapRirMetadata(rdap, contacts);

  return {
    kind: 'ip',
    protocol: 'rdap',
    status: 'registered',
    isAvailable: false,
    isRateLimited: false,
    isPrivacyProtected: contacts.some((c) => c.isRedacted),
    ...(range !== undefined && { range }),
    ...(startAddress !== undefined && { startAddress }),
    ...(endAddress !== undefined && { endAddress }),
    ...(ipVersion !== undefined && { ipVersion }),
    cidrs,
    ...(rdap.name !== undefined && { netName: rdap.name }),
    ...(rdap.handle !== undefined && { handle: rdap.handle }),
    ...(rdap.parentHandle !== undefined && { parent: rdap.parentHandle }),
    ...(rdap.type !== undefined && { netType: rdap.type }),
    ...(organization !== undefined && { organization }),
    ...(orgId !== undefined && { orgId }),
    ...(rdap.country !== undefined && { country: rdap.country.toUpperCase() }),
    originAsns: [],
    abuseEmails,
    description,
    dates,
    contacts,
    notices,
    warnings,
  };
}

function parseRdapAsn(
  rdap: RdapInput,
  dates: ParsedDates,
  contacts: readonly ParsedContact[],
  notices: readonly string[],
  warnings: readonly string[],
): ParsedAsnRecord {
  const startAutnum = rdap.startAutnum;
  const endAutnum = rdap.endAutnum ?? startAutnum;
  const asn = startAutnum;
  const asNumber = asn !== undefined ? `AS${asn}` : undefined;

  const { organization, orgId, abuseEmails, description } = extractRdapRirMetadata(rdap, contacts);

  return {
    kind: 'asn',
    protocol: 'rdap',
    status: 'registered',
    isAvailable: false,
    isRateLimited: false,
    isPrivacyProtected: contacts.some((c) => c.isRedacted),
    ...(asn !== undefined && { asn }),
    ...(asNumber !== undefined && { asNumber }),
    ...(startAutnum !== undefined && { startAutnum }),
    ...(endAutnum !== undefined && { endAutnum }),
    ...(rdap.name !== undefined && { name: rdap.name }),
    ...(rdap.handle !== undefined && { handle: rdap.handle }),
    ...(organization !== undefined && { organization }),
    ...(orgId !== undefined && { orgId }),
    ...(rdap.country !== undefined && { country: rdap.country.toUpperCase() }),
    abuseEmails,
    description,
    dates,
    contacts,
    notices,
    warnings,
  };
}

/** Parses an RFC 9083 RDAP object (or JSON string) into a normalized ParsedRecord. */
export function parseRdap(input: RdapInput | string, options: ParseOptions = {}): ParsedRecord {
  let rdap: RdapInput;

  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) {
      throw new ParseError('empty_input', 'RDAP input must not be empty');
    }
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        throw new ParseError('invalid_rdap', 'RDAP JSON payload must be an object');
      }
      rdap = parsed as RdapInput;
    } catch (err) {
      if (err instanceof ParseError) throw err;
      throw new ParseError('invalid_rdap', 'Invalid RDAP JSON string', err);
    }
  } else if (typeof input === 'object' && input !== null && !Array.isArray(input)) {
    rdap = input;
  } else {
    throw new ParseError('invalid_rdap', 'RDAP input must be an object or JSON string');
  }

  const kind = inferRdapKind(rdap, options.kind);
  const warnings: string[] = [];
  const dates = extractRdapDates(rdap, warnings);
  const contacts: ParsedContact[] = [];
  collectContacts(rdap.entities, contacts);
  const notices = extractRdapNotices(rdap);

  switch (kind) {
    case 'domain':
      return parseRdapDomain(rdap, options, dates, contacts, notices, warnings);
    case 'ip':
      return parseRdapIp(rdap, dates, contacts, notices, warnings);
    case 'asn':
      return parseRdapAsn(rdap, dates, contacts, notices, warnings);
  }
}
