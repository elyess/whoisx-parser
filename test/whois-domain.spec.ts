import { describe, expect, it } from 'vitest';

import { parseWhoisDomain } from '../src/whois/domain.js';

describe('whois/domain', () => {
  it('parses standard ICANN / Verisign + registrar output', () => {
    const raw = `
Domain Name: EXAMPLE.COM
Registry Domain ID: 2336799_DOMAIN_COM-VRSN
Registrar WHOIS Server: whois.iana.org
Registrar URL: http://res-dom.iana.org
Updated Date: 2024-08-14T07:01:34Z
Creation Date: 1995-08-14T04:00:00Z
Registry Expiry Date: 2026-08-13T04:00:00Z
Registrar: RESERVED-Internet Assigned Numbers Authority
Registrar IANA ID: 376
Registrar Abuse Contact Email: abuse@iana.org
Registrar Abuse Contact Phone: +1.3108239358
Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Registrant Organization: REDACTED FOR PRIVACY
Registrant Country: US
Name Server: A.IANA-SERVERS.NET
Name Server: B.IANA-SERVERS.NET 199.43.133.53
DNSSEC: signedDelegation
>>> Last update of whois database: 2026-01-01T00:00:00Z <<<
`;

    const res = parseWhoisDomain(raw, { includeRawFields: true });
    expect(res.kind).toBe('domain');
    expect(res.status).toBe('registered');
    expect(res.isAvailable).toBe(false);
    expect(res.isPrivacyProtected).toBe(true);
    expect(res.domain).toBe('example.com');
    expect(res.tld).toBe('com');
    expect(res.registryId).toBe('2336799_DOMAIN_COM-VRSN');
    expect(res.registrar).toEqual({
      name: 'RESERVED-Internet Assigned Numbers Authority',
      ianaId: '376',
      url: 'http://res-dom.iana.org',
      whoisServer: 'whois.iana.org',
      abuseEmail: 'abuse@iana.org',
      abusePhone: '+1.3108239358',
    });
    expect(res.statuses).toEqual(['clientDeleteProhibited', 'clientTransferProhibited']);
    expect(res.nameservers).toEqual([
      { host: 'a.iana-servers.net' },
      { host: 'b.iana-servers.net', ipv4: ['199.43.133.53'] },
    ]);
    expect(res.dates.created).toBe('1995-08-14T04:00:00.000Z');
    expect(res.dates.expires).toBe('2026-08-13T04:00:00.000Z');
    expect(res.dnssec).toEqual({ signed: true, raw: 'signedDelegation' });
    expect(res.contacts[0]).toMatchObject({
      role: 'registrant',
      organization: 'REDACTED FOR PRIVACY',
      country: 'US',
      isRedacted: true,
    });
    expect(res.rawFields?.['domain name']).toEqual(['EXAMPLE.COM']);
  });

  it('parses Nominet (.uk) indented multi-line blocks', () => {
    const raw = `
    Domain name:
        example.co.uk

    Registrar:
        Nominet UK [Tag = NOMINET]
        URL: http://www.nominet.uk

    Relevant dates:
        Registered on: 01-Aug-1996
        Expiry date:  01-Aug-2026
        Last updated:  10-Jul-2024

    Registration status:
        Registered until expiry date.

    Name servers:
        ns1.example.co.uk
        ns2.example.co.uk
`;

    const res = parseWhoisDomain(raw, { tld: 'co.uk', includeRawFields: true });
    expect(res.domain).toBe('example.co.uk');
    expect(res.tld).toBe('co.uk');
    expect(res.registrar?.name).toBe('Nominet UK');
    expect(res.dates.created).toBe('1996-08-01T00:00:00.000Z');
    expect(res.dates.expires).toBe('2026-08-01T00:00:00.000Z');
    expect(res.nameservers.map((n) => n.host)).toEqual(['ns1.example.co.uk', 'ns2.example.co.uk']);

    // Bare URLs and IPv6 addresses inside indented blocks must not pollute rawFields
    const withBareLines = parseWhoisDomain(
      'Registrar:\n  Example Registrar\n  https://registrar.example.uk\nName servers:\n  ns1.example.uk\n  2001:db8::1\n',
      { includeRawFields: true },
    );
    expect(withBareLines.rawFields?.['https']).toBeUndefined();
    expect(withBareLines.rawFields?.['2001']).toBeUndefined();
  });

  it('parses DENIC (.de) both registered and free', () => {
    const registered = `
Domain: example.de
Nserver: ns1.example.de
Nserver: ns2.example.de 2001:db8::1
Status: connect
Changed: 2024-05-12T10:20:30+02:00
`;
    const r1 = parseWhoisDomain(registered);
    expect(r1.status).toBe('registered');
    expect(r1.domain).toBe('example.de');
    expect(r1.nameservers).toEqual([
      { host: 'ns1.example.de' },
      { host: 'ns2.example.de', ipv6: ['2001:db8::1'] },
    ]);
    expect(r1.dates.updated).toBe('2024-05-12T08:20:30.000Z');

    const free = `
Domain: totally-free-example.de
Status: free
`;
    const r2 = parseWhoisDomain(free);
    expect(r2.isAvailable).toBe(true);
    expect(r2.status).toBe('available');
  });

  it('parses JPRS (.jp) bracketed syntax, TCINET (.ru), Registro.br (.br), and DNS.be (.be)', () => {
    const jp = `
[Domain Name]                   EXAMPLE.JP
[Created on]                    2010/04/01
[Expires on]                    2026/04/30
[Last Updated]                  2025/05/01 09:00:00 (JST)
[Status]                        Active
[Name Server]                   ns1.example.jp
[Name Server]                   ns2.example.jp
`;
    const rJp = parseWhoisDomain(jp);
    expect(rJp.domain).toBe('example.jp');
    expect(rJp.dates.created).toBe('2010-04-01T00:00:00.000Z');
    expect(rJp.dates.updated).toBe('2025-05-01T00:00:00.000Z');
    expect(rJp.statuses).toEqual(['ok']);

    const ru = `
domain:        EXAMPLE.RU
nserver:       ns1.example.ru.
state:         REGISTERED, DELEGATED, VERIFIED
registrar:     RU-CENTER-RU
created:       2005-03-10T00:00:00Z
paid-till:     2026-03-10T00:00:00Z
`;
    const rRu = parseWhoisDomain(ru);
    expect(rRu.domain).toBe('example.ru');
    expect(rRu.registrar?.name).toBe('RU-CENTER-RU');
    expect(rRu.statuses).toEqual(['REGISTERED', 'DELEGATED', 'VERIFIED']);
    expect(rRu.dates.expires).toBe('2026-03-10T00:00:00.000Z');

    const br = `
domain:      example.com.br
owner:       Example Ltda
nserver:     ns1.example.com.br
created:     20010512 #123456
changed:     20240101
expires:     20260512
status:      published
`;
    const rBr = parseWhoisDomain(br);
    expect(rBr.dates.created).toBe('2001-05-12T00:00:00.000Z');
    expect(rBr.contacts[0]?.name).toBe('Example Ltda');

    const be = `
Domain: example.be
Status: NOT AVAILABLE
Registered: Wed Jan 15 2003
Registrar:
    Name: Example Registrar NV
    Website: https://registrar.example.be
Nameservers:
    ns1.example.be
    ns2.example.be
`;
    const rBe = parseWhoisDomain(be);
    expect(rBe.isAvailable).toBe(false);
    expect(rBe.status).toBe('registered');
    expect(rBe.dates.created).toBe('2003-01-15T00:00:00.000Z');
    expect(rBe.registrar).toEqual({
      name: 'Example Registrar NV',
      url: 'https://registrar.example.be',
    });

    const nicIt = `
Domain:             example.it
Status:             ok
Created:            1999-01-01 00:00:00
Expire Date:        2026-01-01

Registrant
  Organization:     Acme Srl

Admin Contact
  Name:             Mario Rossi
  Organization:     Acme Srl

Technical Contact
  Name:             Tech Desk
  Organization:     Host Srl

Nameservers
  ns1.example.it
`;
    const rIt = parseWhoisDomain(nicIt);
    expect(rIt.contacts.map((c) => c.role)).toEqual(['registrant', 'admin', 'tech']);
    expect(rIt.contacts.find((c) => c.role === 'admin')?.name).toBe('Mario Rossi');
    expect(rIt.contacts.find((c) => c.role === 'tech')?.name).toBe('Tech Desk');
  });

  it('handles available, rate-limited, reserved, and unparseable date warnings cleanly', () => {
    const avail = parseWhoisDomain('No match for domain "UNREGISTERED-12345.COM".\n');
    expect(avail.status).toBe('available');
    expect(avail.isAvailable).toBe(true);

    const limited = parseWhoisDomain('WHOIS LIMIT EXCEEDED - Please try again later.\n');
    expect(limited.status).toBe('rate_limited');
    expect(limited.isRateLimited).toBe(true);

    const reserved = parseWhoisDomain('Status: RESERVED\nThis domain is reserved by the registry.\n');
    expect(reserved.status).toBe('reserved');

    const historic = parseWhoisDomain('Domain Name: old.uk\nRegistered on: before Aug-1996\n');
    expect(historic.dates.created).toBeUndefined();
    expect(historic.dates.raw['created']).toBe('before Aug-1996');
    expect(historic.warnings).toHaveLength(1);

    // Legal footers mentioning rate limiting must not mark valid registered domains as rate_limited
    const withLegalFooter = parseWhoisDomain(
      'Domain Name: EXAMPLE.COM\nRegistrar: Example Registrar\nCreation Date: 2020-01-01T00:00:00Z\n% Automated queries are subject to rate limiting.\n',
    );
    expect(withLegalFooter.status).toBe('registered');
    expect(withLegalFooter.isRateLimited).toBe(false);

    // Rate-limit replies that echo only the Domain: line must still classify as rate_limited
    const echoedRateLimit = parseWhoisDomain(
      'Domain: example.de\n% Number of allowed queries exceeded.\n',
    );
    expect(echoedRateLimit.status).toBe('rate_limited');
    expect(echoedRateLimit.isRateLimited).toBe(true);
  });
});
