import { describe, expect, it } from 'vitest';

import { parseWhoisAsn } from '../src/whois/asn.js';
import { parseWhoisIp } from '../src/whois/ip.js';

describe('whois/ip & whois/asn', () => {
  it('parses ARIN IPv4 WHOIS responses', () => {
    const raw = `
NetRange:       8.8.8.0 - 8.8.8.255
CIDR:           8.8.8.0/24
NetName:        GOGL
NetHandle:      NET-8-8-8-0-2
Parent:         NET8 (NET-8-0-0-0-0)
NetType:        Direct Allocation
OriginAS:       AS15169
Organization:   Google LLC (GOGL)
RegDate:        2023-12-28
Updated:        2023-12-28
OrgName:        Google LLC
OrgId:          GOGL
Country:        US
OrgAbuseName:   Abuse
OrgAbusePhone:  +1-650-253-0000
OrgAbuseEmail:  network-abuse@google.com
OrgTechName:    Google LLC
OrgTechEmail:   arin-contact@google.com
`;

    const res = parseWhoisIp(raw);
    expect(res.kind).toBe('ip');
    expect(res.status).toBe('registered');
    expect(res.range).toBe('8.8.8.0 - 8.8.8.255');
    expect(res.startAddress).toBe('8.8.8.0');
    expect(res.endAddress).toBe('8.8.8.255');
    expect(res.ipVersion).toBe(4);
    expect(res.cidrs).toEqual(['8.8.8.0/24']);
    expect(res.netName).toBe('GOGL');
    expect(res.handle).toBe('NET-8-8-8-0-2');
    expect(res.organization).toBe('Google LLC');
    expect(res.orgId).toBe('GOGL');
    expect(res.country).toBe('US');
    expect(res.originAsns).toEqual(['AS15169']);
    expect(res.abuseEmails).toEqual(['network-abuse@google.com']);
    expect(res.dates.created).toBe('2023-12-28T00:00:00.000Z');
    expect(res.contacts).toHaveLength(2);
  });

  it('parses RIPE NCC IPv6 WHOIS responses including abuse comment notice', () => {
    const raw = `
% Abuse contact for '2a00:1450::/32' is 'network-abuse@google.com'

inet6num:       2a00:1450::/32
netname:        IE-GOOGLE-20080724
descr:          Google Ireland Limited
country:        IE
org:            ORG-GIL10-RIPE
status:         ALLOCATED-BY-RIR
created:        2008-07-24T10:15:00Z
last-modified:  2024-01-10T12:00:00Z
route6:         2a00:1450::/32
origin:         AS15169
`;

    const res = parseWhoisIp(raw);
    expect(res.ipVersion).toBe(6);
    expect(res.cidrs).toEqual(['2a00:1450::/32']);
    expect(res.netName).toBe('IE-GOOGLE-20080724');
    expect(res.country).toBe('IE');
    expect(res.originAsns).toEqual(['AS15169']);
    expect(res.abuseEmails).toEqual(['network-abuse@google.com']);
    expect(res.description).toEqual(['Google Ireland Limited']);

    // Generic contact e-mail fields must not leak into abuseEmails
    const withPersonEmail = parseWhoisIp(`
% Abuse contact for '193.0.6.0 - 193.0.6.255' is 'abuse@isp.example'
inetnum:        193.0.6.0 - 193.0.6.255
netname:        ISP-NET
person:         John Doe
e-mail:         john.doe@isp.example
`);
    expect(withPersonEmail.abuseEmails).toEqual(['abuse@isp.example']);
    expect(withPersonEmail.contacts[0]?.email).toBe('abuse@isp.example');
  });

  it('parses ARIN and RIPE ASN WHOIS responses', () => {
    const arinAsn = `
ASNumber:       13335
ASName:         CLOUDFLARENET
ASHandle:       AS13335
RegDate:        2010-07-14
Updated:        2021-05-26
OrgName:        Cloudflare, Inc.
OrgId:          CLOUD14
Country:        US
OrgAbuseEmail:  abuse@cloudflare.com
`;
    const r1 = parseWhoisAsn(arinAsn);
    expect(r1.kind).toBe('asn');
    expect(r1.asn).toBe(13335);
    expect(r1.asNumber).toBe('AS13335');
    expect(r1.name).toBe('CLOUDFLARENET');
    expect(r1.organization).toBe('Cloudflare, Inc.');
    expect(r1.country).toBe('US');
    expect(r1.abuseEmails).toEqual(['abuse@cloudflare.com']);
    expect(r1.dates.created).toBe('2010-07-14T00:00:00.000Z');

    const ripeAsn = `
% Abuse contact for 'AS3333' is 'abuse@ripe.net'
aut-num:        AS3333
as-name:        RIPE-NCC-AS
descr:          Reseaux IP Europeens Network Coordination Centre (RIPE NCC)
created:        2002-09-24T13:17:04Z
last-modified:  2024-03-01T10:00:00Z
`;
    const r2 = parseWhoisAsn(ripeAsn);
    expect(r2.asn).toBe(3333);
    expect(r2.name).toBe('RIPE-NCC-AS');
    expect(r2.abuseEmails).toEqual(['abuse@ripe.net']);
    expect(r2.description[0]).toContain('RIPE NCC');
  });

  it('handles not-found IP and ASN responses', () => {
    expect(parseWhoisIp('%ERROR:101: no entries found').isAvailable).toBe(true);
    expect(parseWhoisAsn('No match found for AS999999999').isAvailable).toBe(true);
  });
});
