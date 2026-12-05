import { describe, expect, it } from 'vitest';

import { isParseError } from '../src/errors.js';
import { parseRdap } from '../src/rdap/parser.js';
import { parseVcardArray } from '../src/rdap/vcard.js';

describe('rdap/parser & rdap/vcard', () => {
  it('extracts structured fields from RFC 7095 jCard vcardArray', () => {
    const vcard = [
      'vcard',
      [
        ['version', {}, 'text', '4.0'],
        ['fn', {}, 'text', 'Jane Doe'],
        ['org', {}, 'text', 'Example Inc'],
        ['email', {}, 'text', 'mailto:jane@example.com'],
        ['tel', { type: ['voice'] }, 'uri', 'tel:+1-555-0100'],
        ['tel', { type: 'fax' }, 'uri', 'tel:+1-555-0199'],
        [
          'adr',
          { label: '123 Main St\nMontreal QC' },
          'text',
          ['', '', '123 Main St', 'Montreal', 'QC', 'H1A 1A1', 'CA'],
        ],
      ],
    ];

    expect(parseVcardArray(vcard)).toEqual({
      name: 'Jane Doe',
      organization: 'Example Inc',
      email: 'jane@example.com',
      phone: '+1-555-0100',
      fax: '+1-555-0199',
      street: ['123 Main St'],
      city: 'Montreal',
      state: 'QC',
      postalCode: 'H1A 1A1',
      country: 'CA',
    });

    // Label-only adr fallback + array-valued org
    const labelOnly = [
      'vcard',
      [
        ['fn', {}, 'text', ['First', 'Last']],
        ['adr', { label: 'Line 1\nLine 2' }, 'text', []],
      ],
    ];
    expect(parseVcardArray(labelOnly)).toEqual({
      name: 'First, Last',
      street: ['Line 1', 'Line 2'],
    });
    expect(parseVcardArray(undefined)).toEqual({});
  });

  it('parses an RFC 9083 domain RDAP object with nested registrar abuse entity', () => {
    const res = parseRdap({
      objectClassName: 'domain',
      handle: '2336799_DOMAIN_COM-VRSN',
      ldhName: 'xn--bcher-kva.de',
      unicodeName: 'bücher.de',
      status: ['client transfer prohibited', 'active'],
      secureDNS: { delegationSigned: true },
      nameservers: [
        { ldhName: 'NS2.EXAMPLE.DE.' },
        { ldhName: 'NS1.EXAMPLE.DE.', ipAddresses: { v4: ['192.0.2.1'], v6: ['2001:db8::1'] } },
      ],
      events: [
        { eventAction: 'registration', eventDate: '2020-01-01T00:00:00Z' },
        { eventAction: 'last changed', eventDate: '2024-06-01T12:00:00Z' },
        { eventAction: 'expiration', eventDate: '2027-01-01T00:00:00Z' },
      ],
      entities: [
        {
          roles: ['registrar'],
          vcardArray: ['vcard', [['fn', {}, 'text', 'Example Registrar GmbH']]],
          publicIds: [{ type: 'IANA Registrar ID', identifier: '42' }],
          links: [
            { rel: 'self', href: 'https://rdap.example/entity/42' },
            { rel: 'about', href: 'https://registrar.example.de' },
          ],
          entities: [
            {
              roles: ['abuse'],
              vcardArray: [
                'vcard',
                [
                  ['fn', {}, 'text', 'Abuse Desk'],
                  ['email', {}, 'text', 'abuse@registrar.example.de'],
                  ['tel', { type: 'voice' }, 'uri', 'tel:+49-30-123456'],
                ],
              ],
            },
          ],
        },
        {
          roles: ['registrant'],
          vcardArray: ['vcard', [['fn', {}, 'text', 'REDACTED FOR PRIVACY']]],
        },
      ],
      notices: [{ title: 'Terms of Use', description: ['For informational purposes only.'] }],
    });

    expect(res.kind).toBe('domain');
    if (res.kind !== 'domain') throw new Error('expected domain');
    expect(res.protocol).toBe('rdap');
    expect(res.domain).toBe('xn--bcher-kva.de');
    expect(res.unicodeDomain).toBe('bücher.de');
    expect(res.tld).toBe('de');
    expect(res.statuses).toEqual(['clientTransferProhibited', 'ok']);
    expect(res.dnssec).toEqual({ signed: true, raw: 'signedDelegation' });
    expect(res.nameservers).toEqual([
      { host: 'ns1.example.de', ipv4: ['192.0.2.1'], ipv6: ['2001:db8::1'] },
      { host: 'ns2.example.de' },
    ]);
    expect(res.registrar).toEqual({
      name: 'Example Registrar GmbH',
      ianaId: '42',
      url: 'https://registrar.example.de',
      abuseEmail: 'abuse@registrar.example.de',
      abusePhone: '+49-30-123456',
    });
    expect(res.isPrivacyProtected).toBe(true);
    expect(res.notices).toContain('Terms of Use');

    // Prefer "last changed" over "last update of RDAP database" regardless of event order
    const ordered = parseRdap({
      objectClassName: 'domain',
      ldhName: 'example.com',
      events: [
        { eventAction: 'last update of RDAP database', eventDate: '2026-12-05T15:00:00Z' },
        { eventAction: 'last changed', eventDate: '2024-01-10T08:00:00Z' },
      ],
    });
    expect(ordered.dates.updated).toBe('2024-01-10T08:00:00.000Z');
  });

  it('parses RDAP IP network and ASN objects', () => {
    const ip = parseRdap({
      objectClassName: 'ip network',
      handle: 'NET-8-8-8-0-2',
      startAddress: '8.8.8.0',
      endAddress: '8.8.8.255',
      ipVersion: 'v4',
      name: 'GOGL',
      type: 'DIRECT ALLOCATION',
      country: 'us',
      cidr0_cidrs: [{ v4prefix: '8.8.8.0', length: 24 }],
      entities: [
        {
          handle: 'GOGL',
          roles: ['registrant'],
          vcardArray: ['vcard', [['fn', {}, 'text', 'Google LLC']]],
        },
        {
          roles: ['abuse'],
          vcardArray: ['vcard', [['email', {}, 'text', 'network-abuse@google.com']]],
        },
      ],
    });
    expect(ip.kind).toBe('ip');
    if (ip.kind !== 'ip') throw new Error('expected ip');
    expect(ip.range).toBe('8.8.8.0 - 8.8.8.255');
    expect(ip.ipVersion).toBe(4);
    expect(ip.cidrs).toEqual(['8.8.8.0/24']);
    expect(ip.organization).toBe('Google LLC');
    expect(ip.country).toBe('US');
    expect(ip.abuseEmails).toEqual(['network-abuse@google.com']);

    const asn = parseRdap(
      JSON.stringify({
        objectClassName: 'autnum',
        handle: 'AS13335',
        startAutnum: 13335,
        endAutnum: 13335,
        name: 'CLOUDFLARENET',
        country: 'US',
      }),
    );
    expect(asn.kind).toBe('asn');
    if (asn.kind !== 'asn') throw new Error('expected asn');
    expect(asn.asn).toBe(13335);
    expect(asn.asNumber).toBe('AS13335');
    expect(asn.name).toBe('CLOUDFLARENET');

    // IPv6 RDAP network + administrative/technical/billing roles + remarks
    const v6 = parseRdap({
      objectClassName: 'ip network',
      startAddress: '2001:db8::',
      endAddress: '2001:db8::ffff',
      ipVersion: 'v6',
      parentHandle: 'NET6-PARENT',
      cidr0_cidrs: [{ v6prefix: '2001:db8::', length: 32 }],
      remarks: [{ description: ['Documentation prefix'] }],
      entities: [
        { roles: ['administrative'], vcardArray: ['vcard', [['fn', {}, 'text', 'Admin User']]] },
        { roles: ['technical'], vcardArray: ['vcard', [['fn', {}, 'text', 'Tech User']]] },
        { roles: ['billing'], vcardArray: ['vcard', [['fn', {}, 'text', 'Billing User']]] },
      ],
    });
    expect(v6.kind).toBe('ip');
    if (v6.kind !== 'ip') throw new Error('expected ip');
    expect(v6.ipVersion).toBe(6);
    expect(v6.parent).toBe('NET6-PARENT');
    expect(v6.cidrs).toEqual(['2001:db8::/32']);
    expect(v6.contacts.map((c) => c.role)).toEqual(['admin', 'tech', 'billing']);
  });

  it('throws ParseError on empty or invalid RDAP inputs', () => {
    expect(() => parseRdap('')).toThrow();
    try {
      parseRdap('{bad json');
      expect.fail('expected error');
    } catch (err) {
      expect(isParseError(err)).toBe(true);
      if (isParseError(err)) expect(err.code).toBe('invalid_rdap');
    }
    try {
      parseRdap({ unknown: true });
      expect.fail('expected error');
    } catch (err) {
      expect(isParseError(err)).toBe(true);
      if (isParseError(err)) expect(err.code).toBe('invalid_rdap');
    }
  });
});
