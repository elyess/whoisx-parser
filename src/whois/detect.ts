import type { RecordKind } from '../types.js';
import type { ExtractedFields } from '../util/fields.js';

const ASN_KEYS = ['asnumber', 'aut-num', 'asname', 'as-name', 'ashandle'];
const IP_KEYS = ['netrange', 'inetnum', 'inet6num', 'cidr', 'netname', 'nethandle', 'route', 'route6'];
const DOMAIN_KEYS = [
  'domain name',
  'domain',
  'registrar',
  'registrar name',
  'sponsoring registrar',
  'name server',
  'nserver',
  'nameservers',
  'registry domain id',
  'domain status',
];

/** Infers whether raw WHOIS fields describe a domain, IP network, or ASN. */
export function detectWhoisKind(extracted: ExtractedFields): RecordKind {
  const { fields, blocks } = extracted;

  let asnScore = 0;
  let ipScore = 0;
  let domainScore = 0;

  for (const key of ASN_KEYS) {
    if (fields.has(key)) asnScore += 3;
  }

  for (const key of IP_KEYS) {
    if (fields.has(key)) ipScore += 3;
  }

  for (const key of DOMAIN_KEYS) {
    if (fields.has(key) || blocks.has(key)) domainScore += 2;
  }

  // Prefer ASN when aut-num / asnumber is explicitly present and no inetnum/netrange exists
  if (asnScore > 0 && asnScore >= ipScore && asnScore >= domainScore) {
    return 'asn';
  }
  if (ipScore > 0 && ipScore > domainScore) {
    return 'ip';
  }
  return 'domain';
}
