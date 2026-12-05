const MONTHS: Readonly<Record<string, number>> = {
  jan: 0,
  january: 0,
  feb: 1,
  february: 1,
  mar: 2,
  march: 2,
  apr: 3,
  april: 3,
  may: 4,
  jun: 5,
  june: 5,
  jul: 6,
  july: 6,
  aug: 7,
  august: 7,
  sep: 8,
  sept: 8,
  september: 8,
  oct: 9,
  october: 9,
  nov: 10,
  november: 10,
  dec: 11,
  december: 11,
};

const TZ_OFFSETS_MIN: Readonly<Record<string, number>> = {
  UTC: 0,
  GMT: 0,
  Z: 0,
  JST: 9 * 60,
  KST: 9 * 60,
  CST: 8 * 60,
  CET: 60,
  CEST: 120,
  EET: 120,
  EEST: 180,
  EST: -5 * 60,
  EDT: -4 * 60,
  PST: -8 * 60,
  PDT: -7 * 60,
  BRT: -3 * 60,
  MSK: 3 * 60,
};

function toIsoUtc(
  year: number,
  monthZeroBased: number,
  day: number,
  hour = 0,
  minute = 0,
  second = 0,
  offsetMinutes = 0,
): string | undefined {
  if (year < 1970 || year > 2150 || monthZeroBased < 0 || monthZeroBased > 11) {
    return undefined;
  }
  if (day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60) {
    return undefined;
  }
  const ms = Date.UTC(year, monthZeroBased, day, hour, minute, second) - offsetMinutes * 60_000;
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return undefined;
  // Guard against rolled-over dates like Feb 31
  const check = new Date(Date.UTC(year, monthZeroBased, day));
  if (check.getUTCMonth() !== monthZeroBased || check.getUTCDate() !== day) {
    return undefined;
  }
  return date.toISOString();
}

function parseTimezoneOffset(tz: string | undefined): number {
  if (!tz) return 0;
  const cleaned = tz.trim().replace(/^\(|\)$/g, '').toUpperCase();
  if (TZ_OFFSETS_MIN[cleaned] !== undefined) {
    return TZ_OFFSETS_MIN[cleaned];
  }
  const m = /^([+-])(\d{2}):?(\d{2})$/.exec(cleaned);
  if (m?.[1] && m[2] && m[3]) {
    const sign = m[1] === '-' ? -1 : 1;
    return sign * (Number(m[2]) * 60 + Number(m[3]));
  }
  return 0;
}

/** Parses common WHOIS and RDAP date strings into ISO-8601 UTC, or returns undefined if unparseable. */
export function parseWhoisDate(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  // Strip trailing Registro.br IDs ("20010512 #123456") and trailing periods ("2005. 01. 15.")
  const cleaned = raw
    .trim()
    .replace(/\s+#\d+$/, '')
    .replace(/\s+\(UTC\)$/i, ' UTC')
    .replace(/\.$/, '')
    .trim();

  if (!cleaned || /^before\s+/i.test(cleaned)) {
    return undefined;
  }

  // Standard ISO-8601 with explicit offset or Z
  const iso =
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})$/i.exec(
      cleaned,
    );
  if (iso?.[1] && iso[2] && iso[3] && iso[4] && iso[5] && iso[6] && iso[8]) {
    const offset = parseTimezoneOffset(iso[8]);
    const base = toIsoUtc(
      Number(iso[1]),
      Number(iso[2]) - 1,
      Number(iso[3]),
      Number(iso[4]),
      Number(iso[5]),
      Number(iso[6]),
      offset,
    );
    if (!base) return undefined;
    if (iso[7]) {
      const ms = Date.parse(cleaned);
      return Number.isNaN(ms) ? base : new Date(ms).toISOString();
    }
    return base;
  }

  // YYYY-MM-DD / YYYY/MM/DD / YYYY.MM.DD with optional time & timezone (also KRNIC "2005. 01. 15")
  const ymd =
    /^(\d{4})[-/.]\s*(\d{1,2})[-/.]\s*(\d{1,2})(?:[T\s]+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?(?:\s*(\(?[A-Za-z]{1,5}\)?|[+-]\d{2}:?\d{2}))?)?$/.exec(
      cleaned,
    );
  if (ymd?.[1] && ymd[2] && ymd[3]) {
    const offset = parseTimezoneOffset(ymd[7]);
    return toIsoUtc(
      Number(ymd[1]),
      Number(ymd[2]) - 1,
      Number(ymd[3]),
      ymd[4] ? Number(ymd[4]) : 0,
      ymd[5] ? Number(ymd[5]) : 0,
      ymd[6] ? Number(ymd[6]) : 0,
      offset,
    );
  }

  // Compact YYYYMMDD (Registro.br, old RIPE changed lines)
  const compact = /^(\d{4})(\d{2})(\d{2})$/.exec(cleaned);
  if (compact?.[1] && compact[2] && compact[3]) {
    return toIsoUtc(Number(compact[1]), Number(compact[2]) - 1, Number(compact[3]));
  }

  // DD-Mon-YYYY / DD Mon YYYY with optional time (Nominet .uk, PIR, CIRA)
  const dmyWord =
    /^(\d{1,2})[-\s]([A-Za-z]{3,9})[-\s](\d{4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s*([A-Za-z]{1,5}|[+-]\d{2}:?\d{2}))?)?$/.exec(
      cleaned,
    );
  if (dmyWord?.[1] && dmyWord[2] && dmyWord[3]) {
    const month = MONTHS[dmyWord[2].toLowerCase()];
    if (month !== undefined) {
      const offset = parseTimezoneOffset(dmyWord[7]);
      return toIsoUtc(
        Number(dmyWord[3]),
        month,
        Number(dmyWord[1]),
        dmyWord[4] ? Number(dmyWord[4]) : 0,
        dmyWord[5] ? Number(dmyWord[5]) : 0,
        dmyWord[6] ? Number(dmyWord[6]) : 0,
        offset,
      );
    }
  }

  // Weekday Mon DD YYYY (DNS Belgium .be: "Wed Jan 15 2003") or Mon DD YYYY
  const mdyWord =
    /^(?:[A-Za-z]{3,9},?\s+)?([A-Za-z]{3,9})\s+(\d{1,2}),?\s+(\d{4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/.exec(
      cleaned,
    );
  if (mdyWord?.[1] && mdyWord[2] && mdyWord[3]) {
    const month = MONTHS[mdyWord[1].toLowerCase()];
    if (month !== undefined) {
      return toIsoUtc(
        Number(mdyWord[3]),
        month,
        Number(mdyWord[2]),
        mdyWord[4] ? Number(mdyWord[4]) : 0,
        mdyWord[5] ? Number(mdyWord[5]) : 0,
        mdyWord[6] ? Number(mdyWord[6]) : 0,
      );
    }
  }

  // DD/MM/YYYY or DD.MM.YYYY (European registries like AFNIC .fr)
  const dmyNum =
    /^(\d{1,2})[/.](\d{1,2})[/.](\d{4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/.exec(cleaned);
  if (dmyNum?.[1] && dmyNum[2] && dmyNum[3]) {
    return toIsoUtc(
      Number(dmyNum[3]),
      Number(dmyNum[2]) - 1,
      Number(dmyNum[1]),
      dmyNum[4] ? Number(dmyNum[4]) : 0,
      dmyNum[5] ? Number(dmyNum[5]) : 0,
      dmyNum[6] ? Number(dmyNum[6]) : 0,
    );
  }

  return undefined;
}
