import { describe, expect, it } from 'vitest';

import { parseWhoisDate } from '../src/util/dates.js';

describe('util/dates', () => {
  it('parses ISO-8601 dates with Z and numeric offsets', () => {
    expect(parseWhoisDate('2024-05-12T10:20:30Z')).toBe('2024-05-12T10:20:30.000Z');
    expect(parseWhoisDate('2024-05-12T10:20:30+02:00')).toBe('2024-05-12T08:20:30.000Z');
    expect(parseWhoisDate('2024-05-12 10:20:30 UTC')).toBe('2024-05-12T10:20:30.000Z');
  });

  it('parses JPRS, KRNIC, NIC.pl, and Registro.br formats', () => {
    expect(parseWhoisDate('2025/05/31 09:00:00 (JST)')).toBe('2025-05-31T00:00:00.000Z');
    expect(parseWhoisDate('2005. 01. 15.')).toBe('2005-01-15T00:00:00.000Z');
    expect(parseWhoisDate('2003.01.15 12:30:00')).toBe('2003-01-15T12:30:00.000Z');
    expect(parseWhoisDate('20010512 #123456')).toBe('2001-05-12T00:00:00.000Z');
  });

  it('parses Nominet, DNS Belgium, and DD/MM/YYYY European formats', () => {
    expect(parseWhoisDate('01-Aug-1996')).toBe('1996-08-01T00:00:00.000Z');
    expect(parseWhoisDate('15-Jan-2025 14:30:00 UTC')).toBe('2025-01-15T14:30:00.000Z');
    expect(parseWhoisDate('Wed Jan 15 2003')).toBe('2003-01-15T00:00:00.000Z');
    expect(parseWhoisDate('15/01/2025')).toBe('2025-01-15T00:00:00.000Z');
  });

  it('returns undefined for historic "before ..." strings and invalid dates', () => {
    expect(parseWhoisDate('before Aug-1996')).toBeUndefined();
    expect(parseWhoisDate('2024-02-31')).toBeUndefined();
    expect(parseWhoisDate('2024-02-31T00:00:00Z')).toBeUndefined();
    expect(parseWhoisDate('2024-02-31T10:20:30.123Z')).toBeUndefined();
    expect(parseWhoisDate('2024-05-12T10:20:30.123Z')).toBe('2024-05-12T10:20:30.123Z');
    expect(parseWhoisDate('not-a-date')).toBeUndefined();
    expect(parseWhoisDate(undefined)).toBeUndefined();
  });
});
