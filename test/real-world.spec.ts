import { describe, expect, it } from 'vitest';

import { parse, parseAsn, parseDomain, parseIp } from '../src/parse.js';

describe('real-world hostname, IP, CIDR, and ASN fixtures', () => {
  it('parses realistic google.com WHOIS (with MarkMonitor legal footer) and cloudflare.com RDAP', () => {
    const googleWhois = `
Domain Name: google.com
Registry Domain ID: 2138514_DOMAIN_COM-VRSN
Registrar WHOIS Server: whois.markmonitor.com
Registrar URL: http://www.markmonitor.com
Updated Date: 2019-09-09T15:39:04+0000
Creation Date: 1997-09-15T07:00:00+0000
Registrar Registration Expiration Date: 2028-09-13T07:00:00+0000
Registrar: MarkMonitor, Inc.
Registrar IANA ID: 292
Registrar Abuse Contact Email: abusecomplaints@markmonitor.com
Registrar Abuse Contact Phone: +1.2086851750
Domain Status: clientUpdateProhibited (https://www.icann.org/epp#clientUpdateProhibited)
Domain Status: clientTransferProhibited (https://www.icann.org/epp#clientTransferProhibited)
Domain Status: serverDeleteProhibited (https://www.icann.org/epp#serverDeleteProhibited)
Registrant Organization: Google LLC
Registrant State/Province: CA
Registrant Country: US
Name Server: ns1.google.com
Name Server: ns2.google.com
Name Server: ns3.google.com
Name Server: ns4.google.com
DNSSEC: unsigned
>>> Last update of WHOIS database: 2026-12-05T14:00:00+0000 <<<
% Automated high-volume queries are subject to rate limiting.
`;

    const google = parseDomain(googleWhois);
    expect(google.status).toBe('registered');
    expect(google.isRateLimited).toBe(false);
    expect(google.domain).toBe('google.com');
    expect(google.registrar?.name).toBe('MarkMonitor, Inc.');
    expect(google.registrar?.ianaId).toBe('292');
    expect(google.dates.created).toBe('1997-09-15T07:00:00.000Z');
    expect(google.dates.expires).toBe('2028-09-13T07:00:00.000Z');
    expect(google.nameservers.map((n) => n.host)).toEqual([
      'ns1.google.com',
      'ns2.google.com',
      'ns3.google.com',
      'ns4.google.com',
    ]);
    expect(google.statuses).toEqual([
      'clientUpdateProhibited',
      'clientTransferProhibited',
      'serverDeleteProhibited',
    ]);

    const cloudflareRdap = parse({
      objectClassName: 'domain',
      handle: '1542998887_DOMAIN_COM-VRSN',
      ldhName: 'CLOUDFLARE.COM',
      status: ['client delete prohibited', 'client transfer prohibited'],
      events: [
        { eventAction: 'last update of RDAP database', eventDate: '2026-12-05T15:00:00Z' },
        { eventAction: 'registration', eventDate: '2009-02-17T22:07:54Z' },
        { eventAction: 'last changed', eventDate: '2024-05-10T18:12:00Z' },
        { eventAction: 'expiration', eventDate: '2033-02-17T22:07:54Z' },
      ],
      nameservers: [
        { objectClassName: 'nameserver', ldhName: 'NS3.CLOUDFLARE.COM' },
        { objectClassName: 'nameserver', ldhName: 'NS4.CLOUDFLARE.COM' },
      ],
      secureDNS: { delegationSigned: true },
      entities: [
        {
          roles: ['registrar'],
          publicIds: [{ type: 'IANA Registrar ID', identifier: '1910' }],
          vcardArray: ['vcard', [['fn', {}, 'text', 'Cloudflare, Inc.']]],
          links: [
            { rel: 'self', href: 'https://rdap.verisign.com/com/v1/entity/1910' },
            { rel: 'about', href: 'https://www.cloudflare.com' },
          ],
        },
      ],
    });
    expect(cloudflareRdap.kind).toBe('domain');
    if (cloudflareRdap.kind === 'domain') {
      expect(cloudflareRdap.domain).toBe('cloudflare.com');
      expect(cloudflareRdap.dates.updated).toBe('2024-05-10T18:12:00.000Z');
      expect(cloudflareRdap.registrar?.url).toBe('https://www.cloudflare.com');
      expect(cloudflareRdap.dnssec?.signed).toBe(true);
    }
  });

  it('parses realistic AFNIC (.fr), APNIC (1.1.1.1), ARIN IPv6 (2606:4700::), and Cloudflare AS13335', () => {
    const afnicFr = `
domain:      afnic.fr
status:      ACTIVE
registrar:   AFNIC
created:     27/05/1996
Expiry Date: 27/05/2027
last-update: 15/03/2025
nserver:     ns1.nic.fr
nserver:     ns2.nic.fr
`;
    const fr = parseDomain(afnicFr, { tld: 'fr' });
    expect(fr.status).toBe('registered');
    expect(fr.domain).toBe('afnic.fr');
    expect(fr.dates.created).toBe('1996-05-27T00:00:00.000Z');
    expect(fr.dates.expires).toBe('2027-05-27T00:00:00.000Z');
    expect(fr.statuses).toEqual(['ok']);

    const apnic1111 = `
% Abuse contact for '1.1.1.0 - 1.1.1.255' is 'helpdesk@apnic.net'
inetnum:        1.1.1.0 - 1.1.1.255
netname:        APNIC-LABS
descr:          APNIC and Cloudflare DNS Resolver project
country:        AU
status:         ASSIGNED PORTABLE
last-modified:  2023-04-26T22:57:58Z
person:         APNIC Research
e-mail:         research@apnic.net
route:          1.1.1.0/24
origin:         AS13335
`;
    const ip1111 = parseIp(apnic1111);
    expect(ip1111.ipVersion).toBe(4);
    expect(ip1111.cidrs).toEqual(['1.1.1.0/24']);
    expect(ip1111.originAsns).toEqual(['AS13335']);
    expect(ip1111.abuseEmails).toEqual(['helpdesk@apnic.net']);

    const cfV6 = parseIp({
      objectClassName: 'ip network',
      handle: 'NET6-2606-4700-1',
      startAddress: '2606:4700::',
      endAddress: '2606:4700:ffff:ffff:ffff:ffff:ffff:ffff',
      ipVersion: 'v6',
      name: 'CLOUDFLARENET',
      country: 'US',
      cidr0_cidrs: [{ v6prefix: '2606:4700::', length: 32 }],
      entities: [
        {
          handle: 'CLOUD14',
          roles: ['registrant'],
          vcardArray: ['vcard', [['fn', {}, 'text', 'Cloudflare, Inc.']]],
        },
      ],
    });
    expect(cfV6.ipVersion).toBe(6);
    expect(cfV6.cidrs).toEqual(['2606:4700::/32']);
    expect(cfV6.organization).toBe('Cloudflare, Inc.');

    const googleAsn = parseAsn({
      objectClassName: 'autnum',
      handle: 'AS15169',
      startAutnum: 15169,
      endAutnum: 15169,
      name: 'GOOGLE',
      country: 'US',
      entities: [
        {
          handle: 'GOGL',
          roles: ['registrant'],
          vcardArray: ['vcard', [['fn', {}, 'text', 'Google LLC']]],
        },
      ],
    });
    expect(googleAsn.asn).toBe(15169);
    expect(googleAsn.organization).toBe('Google LLC');
  });
});
