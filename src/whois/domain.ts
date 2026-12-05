import type {
  ContactRole,
  ParsedContact,
  ParsedDates,
  ParsedDnssec,
  ParsedDomainRecord,
  ParsedNameserver,
  ParsedRegistrar,
  ParseOptions,
} from '../types.js';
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
  isRedactedValue,
  normalizeEppStatus,
} from '../util/status.js';

const HOST_TOKEN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const IPV6_RE = /^[0-9a-f:]+$/i;

function extractDomainName(extracted: ExtractedFields): string | undefined {
  const inline = firstField(extracted.fields, ['domain name', 'domain', 'domainname']);
  if (inline) {
    const token = inline.split(/\s+/)[0]?.trim().toLowerCase().replace(/\.+$/, '');
    if (token && token.includes('.')) return token;
  }

  // Nominet (.uk) puts the domain on an indented line under "Domain name:"
  const block = extracted.blocks.get('domain name') ?? extracted.blocks.get('domain');
  if (block?.[0]) {
    const token = block[0].split(/\s+/)[0]?.trim().toLowerCase().replace(/\.+$/, '');
    if (token && token.includes('.')) return token;
  }

  return undefined;
}

function extractTldFromDomain(domain: string | undefined, hint?: string): string | undefined {
  if (hint) return hint.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!domain) return undefined;
  const parts = domain.split('.').filter(Boolean);
  return parts.length >= 2 ? parts[parts.length - 1] : undefined;
}

function parseNameserverEntry(raw: string): ParsedNameserver | undefined {
  const cleaned = raw.replace(/[[\]()]/g, ' ').trim();
  const tokens = cleaned.split(/\s+/).filter(Boolean);
  const firstToken = tokens[0]?.toLowerCase().replace(/\.+$/, '');
  if (!firstToken || !HOST_TOKEN_RE.test(firstToken)) return undefined;

  const ipv4: string[] = [];
  const ipv6: string[] = [];
  for (const token of tokens.slice(1)) {
    const t = token.replace(/[,;]+$/, '');
    if (IPV4_RE.test(t)) ipv4.push(t);
    else if (t.includes(':') && IPV6_RE.test(t)) ipv6.push(t.toLowerCase());
  }

  return {
    host: firstToken,
    ...(ipv4.length > 0 && { ipv4 }),
    ...(ipv6.length > 0 && { ipv6 }),
  };
}

function extractNameservers(extracted: ExtractedFields): ParsedNameserver[] {
  const rawLines = [
    ...allFields(extracted.fields, [
      'name server',
      'nserver',
      'nameserver',
      'nameservers',
      'host name',
      'dns',
    ]),
    ...(extracted.blocks.get('name servers') ?? []),
    ...(extracted.blocks.get('nameservers') ?? []),
    ...(extracted.blocks.get('nserver') ?? []),
  ];

  const byHost = new Map<string, { ipv4: Set<string>; ipv6: Set<string> }>();

  for (const line of rawLines) {
    // Some servers return comma-separated nameservers on a single line
    for (const part of line.split(',')) {
      const parsed = parseNameserverEntry(part);
      if (!parsed) continue;
      let entry = byHost.get(parsed.host);
      if (!entry) {
        entry = { ipv4: new Set(), ipv6: new Set() };
        byHost.set(parsed.host, entry);
      }
      for (const ip of parsed.ipv4 ?? []) entry.ipv4.add(ip);
      for (const ip of parsed.ipv6 ?? []) entry.ipv6.add(ip);
    }
  }

  return [...byHost.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([host, ips]) => ({
      host,
      ...(ips.ipv4.size > 0 && { ipv4: [...ips.ipv4] }),
      ...(ips.ipv6.size > 0 && { ipv6: [...ips.ipv6] }),
    }));
}

function extractRegistrar(extracted: ExtractedFields): ParsedRegistrar | undefined {
  let name = firstField(extracted.fields, [
    'registrar',
    'registrar name',
    'sponsoring registrar',
    'registrar.name',
    'registrar.organization',
  ]);

  // Nominet (.uk) puts registrar name on the first indented line under "Registrar:"
  if (!name) {
    const regBlock = extracted.blocks.get('registrar');
    const firstLine = regBlock?.find((l) => !l.includes(':'));
    if (firstLine) {
      name = firstLine.replace(/\s*\[Tag\s*=\s*[^\]]+\]\s*$/i, '').trim();
    }
  }

  const ianaId = firstField(extracted.fields, ['registrar iana id', 'iana id']);
  const url = firstField(extracted.fields, [
    'registrar url',
    'registrar.website',
    'registrar.url',
    'registrar.web',
  ]);
  const whoisServer = firstField(extracted.fields, ['registrar whois server', 'whois server']);
  const abuseEmail = firstField(extracted.fields, [
    'registrar abuse contact email',
    'abuse contact email',
  ]);
  const abusePhone = firstField(extracted.fields, [
    'registrar abuse contact phone',
    'abuse contact phone',
  ]);

  if (!name && !ianaId && !url && !whoisServer && !abuseEmail && !abusePhone) {
    return undefined;
  }

  return {
    ...(name !== undefined && { name }),
    ...(ianaId !== undefined && { ianaId }),
    ...(url !== undefined && { url }),
    ...(whoisServer !== undefined && { whoisServer: whoisServer.toLowerCase().replace(/\.+$/, '') }),
    ...(abuseEmail !== undefined && { abuseEmail }),
    ...(abusePhone !== undefined && { abusePhone }),
  };
}

function extractDomainDates(extracted: ExtractedFields, warnings: string[]): ParsedDates {
  const raw: Record<string, string> = {};

  const createdRaw = firstField(extracted.fields, [
    'creation date',
    'created',
    'created on',
    'registered on',
    'registered',
    'registered date',
    'registration time',
    'registration date',
    'domain registration date',
    'relevant dates.registered on',
  ]);
  const updatedRaw = firstField(extracted.fields, [
    'updated date',
    'last updated',
    'last updated date',
    'last update',
    'last-update',
    'last modified',
    'changed',
    'modified',
    'relevant dates.last updated',
  ]);
  const expiresRaw = firstField(extracted.fields, [
    'registry expiry date',
    'registrar registration expiration date',
    'expiration date',
    'expiry date',
    'expires on',
    'expires',
    'expire date',
    'expiration time',
    'paid-till',
    'renewal date',
    'relevant dates.expiry date',
  ]);

  if (createdRaw) raw['created'] = createdRaw;
  if (updatedRaw) raw['updated'] = updatedRaw;
  if (expiresRaw) raw['expires'] = expiresRaw;

  const created = parseWhoisDate(createdRaw);
  const updated = parseWhoisDate(updatedRaw);
  const expires = parseWhoisDate(expiresRaw);

  if (createdRaw && !created) warnings.push(`Unparseable created date: ${createdRaw}`);
  if (updatedRaw && !updated) warnings.push(`Unparseable updated date: ${updatedRaw}`);
  if (expiresRaw && !expires) warnings.push(`Unparseable expiry date: ${expiresRaw}`);

  return {
    ...(created !== undefined && { created }),
    ...(updated !== undefined && { updated }),
    ...(expires !== undefined && { expires }),
    raw,
  };
}

function extractDnssec(extracted: ExtractedFields): ParsedDnssec | undefined {
  const raw = firstField(extracted.fields, ['dnssec', 'signing key', 'ds-rdata']);
  if (!raw) return undefined;
  const lower = raw.trim().toLowerCase();
  const unsigned =
    lower === 'unsigned' ||
    lower === 'no' ||
    lower === 'inactive' ||
    lower === 'none' ||
    lower === 'unsigned delegation' ||
    lower.startsWith('unsigned');
  return {
    signed: !unsigned,
    raw,
  };
}

function extractRoleContact(
  extracted: ExtractedFields,
  role: ContactRole,
  prefixes: readonly string[],
): ParsedContact | undefined {
  const { fields } = extracted;
  const handle = firstField(
    fields,
    prefixes.flatMap((p) => [`registry ${p} id`, `${p} id`, `${p}.handle`]),
  );
  const name = firstField(fields, [
    ...prefixes.flatMap((p) => [`${p} name`, `${p}.name`]),
    ...(role === 'registrant' ? ['registrant', 'owner'] : []),
  ]);
  const organization = firstField(
    fields,
    prefixes.flatMap((p) => [`${p} organization`, `${p} org`, `${p}.organization`]),
  );
  const email = firstField(
    fields,
    prefixes.flatMap((p) => [`${p} email`, `${p}.email`, `${p}.e-mail`]),
  );
  const phone = firstField(
    fields,
    prefixes.flatMap((p) => [`${p} phone`, `${p}.phone`]),
  );
  const fax = firstField(
    fields,
    prefixes.flatMap((p) => [`${p} fax`, `${p}.fax`]),
  );
  const street = allFields(
    fields,
    prefixes.flatMap((p) => [`${p} street`, `${p}.street`, `${p}.address`]),
  );
  const city = firstField(
    fields,
    prefixes.flatMap((p) => [`${p} city`, `${p}.city`]),
  );
  const state = firstField(
    fields,
    prefixes.flatMap((p) => [`${p} state/province`, `${p} state`, `${p}.state`]),
  );
  const postalCode = firstField(
    fields,
    prefixes.flatMap((p) => [`${p} postal code`, `${p} zip`, `${p}.postal code`]),
  );
  const country = firstField(
    fields,
    prefixes.flatMap((p) => [`${p} country`, `${p}.country`]),
  );

  if (
    !handle &&
    !name &&
    !organization &&
    !email &&
    !phone &&
    !fax &&
    street.length === 0 &&
    !city &&
    !state &&
    !postalCode &&
    !country
  ) {
    return undefined;
  }

  const allValues = [handle, name, organization, email, phone, city, state, postalCode, country, ...street];
  const isRedacted = allValues.some((v) => isRedactedValue(v));

  return {
    role,
    ...(handle !== undefined && { handle }),
    ...(name !== undefined && { name }),
    ...(organization !== undefined && { organization }),
    ...(email !== undefined && { email }),
    ...(phone !== undefined && { phone }),
    ...(fax !== undefined && { fax }),
    ...(street.length > 0 && { street }),
    ...(city !== undefined && { city }),
    ...(state !== undefined && { state }),
    ...(postalCode !== undefined && { postalCode }),
    ...(country !== undefined && { country }),
    isRedacted,
  };
}

/** Parses raw domain WHOIS text across ICANN and major ccTLD formats. */
export function parseWhoisDomain(
  rawText: string,
  options: ParseOptions = {},
  preExtracted?: ExtractedFields,
): ParsedDomainRecord {
  const extracted = preExtracted ?? extractWhoisFields(rawText);
  const warnings: string[] = [];

  const domain = extractDomainName(extracted);
  const tld = extractTldFromDomain(domain, options.tld);
  const registryId = firstField(extracted.fields, ['registry domain id', 'roid']);
  const registrar = extractRegistrar(extracted);
  const nameservers = extractNameservers(extracted);
  const dates = extractDomainDates(extracted, warnings);
  const dnssec = extractDnssec(extracted);

  const rawStatusLines = [
    ...allFields(extracted.fields, ['domain status', 'status', 'state', 'registration status']),
    ...(extracted.blocks.get('registration status') ?? []),
  ];

  // Some registries (e.g. .ru "REGISTERED, DELEGATED, VERIFIED") put comma-separated states on one line
  const rawStatuses = dedupeStrings(
    rawStatusLines.flatMap((line) =>
      line.includes('http://') || line.includes('https://') ? [line] : line.split(','),
    ),
  );
  const statuses = dedupeStrings(rawStatuses.map(normalizeEppStatus));

  const contacts: ParsedContact[] = [];
  const rolePairs: Array<[ContactRole, readonly string[]]> = [
    ['registrant', ['registrant']],
    ['admin', ['admin', 'admin contact', 'administrative contact']],
    ['tech', ['tech', 'tech contact', 'technical contact']],
    ['billing', ['billing', 'billing contact']],
  ];
  for (const [role, prefixes] of rolePairs) {
    const contact = extractRoleContact(extracted, role, prefixes);
    if (contact) contacts.push(contact);
  }

  const hasRegistrationDetails = Boolean(
    registryId || registrar || nameservers.length > 0 || dates.created || dates.expires,
  );
  const hasRecordData = Boolean(domain || hasRegistrationDetails);
  // Don't mark as rate-limited when actual registration fields exist (bare echoed Domain: lines can appear on rate-limit errors)
  const isRateLimited = !hasRegistrationDetails && detectRateLimit(rawText);
  const isReserved = detectReserved(rawText);
  const isPrivacyProtected =
    detectPrivacyProtected(rawText) || contacts.some((c) => c.isRedacted);

  const explicitFreeStatus = rawStatuses.some((s) =>
    /^(?:free|available|not registered)$/i.test(s.trim()),
  );
  const isAvailable =
    !isRateLimited &&
    !isReserved &&
    (explicitFreeStatus || (!hasRecordData && detectAvailability(rawText)));

  const status = classifyRegistrationStatus({
    isAvailable,
    isRateLimited,
    isReserved,
    hasRecordData: hasRecordData && !explicitFreeStatus,
    isPrivacyProtected,
  });

  return {
    kind: 'domain',
    protocol: 'whois',
    status,
    isAvailable,
    isRateLimited,
    isPrivacyProtected,
    ...(domain !== undefined && { domain }),
    ...(tld !== undefined && { tld }),
    ...(registryId !== undefined && { registryId }),
    ...(registrar !== undefined && { registrar }),
    statuses,
    rawStatuses,
    nameservers,
    dates,
    ...(dnssec !== undefined && { dnssec }),
    contacts,
    notices: extracted.notices,
    warnings,
    ...(options.includeRawFields && { rawFields: fieldsToRecord(extracted.fields) }),
  };
}
