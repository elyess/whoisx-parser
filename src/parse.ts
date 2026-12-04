import { ParseError } from './errors.js';
import { parseRdap } from './rdap/parser.js';
import type {
  ClientLookupResultLike,
  ParsedAsnRecord,
  ParsedDomainRecord,
  ParsedIpRecord,
  ParsedRecord,
  ParseInput,
  ParseOptions,
  RdapInput,
  RecordKind,
} from './types.js';
import { extractWhoisFields } from './util/fields.js';
import { parseWhoisAsn } from './whois/asn.js';
import { detectWhoisKind } from './whois/detect.js';
import { parseWhoisDomain } from './whois/domain.js';
import { parseWhoisIp } from './whois/ip.js';

function isClientLookupResult(input: unknown): input is ClientLookupResultLike {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) {
    return false;
  }
  const rec = input as Record<string, unknown>;
  return (
    (rec['protocol'] === 'rdap' || rec['protocol'] === 'whois') &&
    typeof rec['raw'] === 'string'
  );
}

function mapClientKind(kind: ClientLookupResultLike['kind']): RecordKind | undefined {
  switch (kind) {
    case 'domain':
      return 'domain';
    case 'ipv4':
    case 'ipv6':
    case 'ip-cidr':
      return 'ip';
    case 'asn':
      return 'asn';
    default:
      return undefined;
  }
}

function tryParseRdapJsonString(raw: string): RdapInput | undefined {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return undefined;
    }
    const obj = parsed as Record<string, unknown>;
    if (
      'objectClassName' in obj ||
      'rdapConformance' in obj ||
      'ldhName' in obj ||
      'startAddress' in obj ||
      'startAutnum' in obj
    ) {
      return obj;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

/** Parses raw WHOIS text into a normalized domain, IP, or ASN record. */
export function parseWhois(rawText: string, options: ParseOptions = {}): ParsedRecord {
  if (typeof rawText !== 'string') {
    throw new ParseError('invalid_input', 'WHOIS input must be a string');
  }
  if (!rawText.trim()) {
    throw new ParseError('empty_input', 'WHOIS input must not be empty');
  }

  const extracted = extractWhoisFields(rawText);
  const kind = options.kind ?? detectWhoisKind(extracted);

  switch (kind) {
    case 'domain':
      return parseWhoisDomain(rawText, options, extracted);
    case 'ip':
      return parseWhoisIp(rawText, options, extracted);
    case 'asn':
      return parseWhoisAsn(rawText, options, extracted);
  }
}

/**
 * Parses raw WHOIS text, an RFC 9083 RDAP object/JSON string, or a LookupResult
 * returned by @elyessz/whoisx-client into a normalized ParsedRecord.
 */
export function parse(input: ParseInput, options: ParseOptions = {}): ParsedRecord {
  if (input === null || input === undefined) {
    throw new ParseError('empty_input', 'Input must not be empty');
  }

  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) {
      throw new ParseError('empty_input', 'Input string must not be empty');
    }
    const maybeRdap = tryParseRdapJsonString(trimmed);
    if (maybeRdap) {
      return parseRdap(maybeRdap, options);
    }
    return parseWhois(input, options);
  }

  if (isClientLookupResult(input)) {
    const inferredKind = options.kind ?? mapClientKind(input.kind);
    const mergedOptions: ParseOptions = {
      ...options,
      ...(inferredKind !== undefined && { kind: inferredKind }),
      ...(options.tld === undefined && input.tld !== undefined && { tld: input.tld }),
      ...(options.source === undefined && input.source !== undefined && { source: input.source }),
    };

    if (input.protocol === 'rdap' && input.rdap) {
      return parseRdap(input.rdap, mergedOptions);
    }
    return parseWhois(input.raw, mergedOptions);
  }

  return parseRdap(input, options);
}

export function parseDomain(
  input: ParseInput,
  options: Omit<ParseOptions, 'kind'> = {},
): ParsedDomainRecord {
  const result = parse(input, { ...options, kind: 'domain' });
  return result as ParsedDomainRecord;
}

export function parseIp(
  input: ParseInput,
  options: Omit<ParseOptions, 'kind'> = {},
): ParsedIpRecord {
  const result = parse(input, { ...options, kind: 'ip' });
  return result as ParsedIpRecord;
}

export function parseAsn(
  input: ParseInput,
  options: Omit<ParseOptions, 'kind'> = {},
): ParsedAsnRecord {
  const result = parse(input, { ...options, kind: 'asn' });
  return result as ParsedAsnRecord;
}
