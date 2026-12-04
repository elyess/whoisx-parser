import { describe, expect, it } from 'vitest';

import { isParseError } from '../src/errors.js';
import { parse, parseAsn, parseDomain, parseIp, parseWhois } from '../src/parse.js';

describe('unified parse API & whoisx-client compatibility', () => {
  it('auto-detects RDAP JSON strings vs WHOIS domain/IP/ASN text', () => {
    const rdapStr = JSON.stringify({
      objectClassName: 'domain',
      ldhName: 'example.com',
      status: ['ok'],
    });
    const r1 = parse(rdapStr);
    expect(r1.protocol).toBe('rdap');
    expect(r1.kind).toBe('domain');

    const r2 = parse('NetRange: 1.1.1.0 - 1.1.1.255\nCIDR: 1.1.1.0/24\nNetName: APNIC-LABS\n');
    expect(r2.protocol).toBe('whois');
    expect(r2.kind).toBe('ip');

    const r3 = parse('ASNumber: 13335\nASName: CLOUDFLARENET\n');
    expect(r3.protocol).toBe('whois');
    expect(r3.kind).toBe('asn');

    // Direct RDAP object passed to parse()
    const r4 = parse({ objectClassName: 'autnum', startAutnum: 64512, endAutnum: 64520 });
    expect(r4.protocol).toBe('rdap');
    expect(r4.kind).toBe('asn');

    // Dot-leader WHOIS format + ASN range
    const r5 = parseWhois('Domain Name.......: example.org\nDNSSEC............: unsigned\n');
    expect(r5.kind).toBe('domain');
    if (r5.kind === 'domain') {
      expect(r5.domain).toBe('example.org');
      expect(r5.dnssec?.signed).toBe(false);
    }

    const r6 = parseAsn('ASNumber: AS64512 - AS64520\nASName: PRIV-RANGE\n');
    expect(r6.startAutnum).toBe(64512);
    expect(r6.endAutnum).toBe(64520);
  });

  it('accepts @elyessz/whoisx-client LookupResult directly for both RDAP and WHOIS', () => {
    const rdapLookupResult = {
      query: 'example.com',
      normalizedQuery: 'example.com',
      kind: 'domain' as const,
      protocol: 'rdap' as const,
      tld: 'com',
      raw: 'Domain Name: EXAMPLE.COM',
      rdap: {
        objectClassName: 'domain',
        ldhName: 'example.com',
        status: ['client transfer prohibited'],
      },
      source: 'https://rdap.verisign.com/com/v1/domain/example.com',
    };

    const parsedRdap = parseDomain(rdapLookupResult);
    expect(parsedRdap.protocol).toBe('rdap');
    expect(parsedRdap.domain).toBe('example.com');
    expect(parsedRdap.statuses).toEqual(['clientTransferProhibited']);

    const whoisLookupResult = {
      query: '8.8.8.8',
      normalizedQuery: '8.8.8.8',
      kind: 'ipv4' as const,
      protocol: 'whois' as const,
      raw: 'NetRange: 8.8.8.0 - 8.8.8.255\nCIDR: 8.8.8.0/24\nOrgName: Google LLC\n',
      source: 'whois.arin.net',
    };

    const parsedIp = parseIp(whoisLookupResult);
    expect(parsedIp.protocol).toBe('whois');
    expect(parsedIp.cidrs).toEqual(['8.8.8.0/24']);

    const asnLookupResult = {
      query: 'AS13335',
      normalizedQuery: '13335',
      kind: 'asn' as const,
      protocol: 'whois' as const,
      raw: 'ASNumber: 13335\nASName: CLOUDFLARENET\n',
      source: 'whois.arin.net',
    };
    const parsedAsn = parseAsn(asnLookupResult);
    expect(parsedAsn.asn).toBe(13335);
  });

  it('throws ParseError on empty or invalid inputs', () => {
    for (const bad of ['', '   ']) {
      try {
        parse(bad);
        expect.fail('expected ParseError');
      } catch (err) {
        expect(isParseError(err)).toBe(true);
        if (isParseError(err)) {
          expect(err.code).toBe('empty_input');
          expect(err.toJSON()).toMatchObject({ name: 'ParseError', code: 'empty_input' });
        }
      }
    }

    try {
      parseWhois('');
      expect.fail('expected ParseError');
    } catch (err) {
      expect(isParseError(err)).toBe(true);
    }
  });
});
