import { describe, expect, it } from 'vitest';

import {
  detectAvailability,
  detectPrivacyProtected,
  detectRateLimit,
  detectReserved,
  isRedactedValue,
  normalizeEppStatus,
} from '../src/util/status.js';

describe('util/status', () => {
  it('normalizes EPP and RDAP status strings', () => {
    expect(
      normalizeEppStatus('clientTransferProhibited https://icann.org/epp#clientTransferProhibited'),
    ).toBe('clientTransferProhibited');
    expect(normalizeEppStatus('client transfer prohibited')).toBe('clientTransferProhibited');
    expect(normalizeEppStatus('server delete prohibited')).toBe('serverDeleteProhibited');
    expect(normalizeEppStatus('active')).toBe('ok');
    expect(normalizeEppStatus('customStatus')).toBe('customStatus');
  });

  it('detects availability without misclassifying DNS Belgium "Status: NOT AVAILABLE"', () => {
    expect(detectAvailability('No match for "EXAMPLE.COM".')).toBe(true);
    expect(detectAvailability('NOT FOUND')).toBe(true);
    expect(detectAvailability('Status: free')).toBe(true);
    expect(detectAvailability('Status: AVAILABLE')).toBe(true);
    expect(detectAvailability('The queried object does not exist: no matching objects found')).toBe(
      true,
    );
    expect(detectAvailability('Domain: example.be\nStatus: NOT AVAILABLE\n')).toBe(false);
  });

  it('detects rate limits, reserved domains, and privacy redaction', () => {
    expect(detectRateLimit('WHOIS LIMIT EXCEEDED - TOO MANY REQUESTS')).toBe(true);
    expect(detectRateLimit('Query limit exceeded, please try again later.')).toBe(true);
    expect(detectReserved('Status: RESERVED\nThis domain is reserved by the registry.')).toBe(true);
    expect(detectPrivacyProtected('Registrant Organization: REDACTED FOR PRIVACY')).toBe(true);
    expect(isRedactedValue('Domains By Proxy, LLC')).toBe(true);
    expect(isRedactedValue('Example Corp')).toBe(false);
  });
});
