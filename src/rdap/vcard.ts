export interface ExtractedVcard {
  readonly name?: string;
  readonly organization?: string;
  readonly email?: string;
  readonly phone?: string;
  readonly fax?: string;
  readonly street?: readonly string[];
  readonly city?: string;
  readonly state?: string;
  readonly postalCode?: string;
  readonly country?: string;
}

function asNonEmptyString(value: unknown): string | undefined {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed || undefined;
  }
  if (Array.isArray(value)) {
    const joined = value
      .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
      .map((v) => v.trim())
      .join(', ');
    return joined || undefined;
  }
  return undefined;
}

function getParamType(params: unknown): string[] {
  if (typeof params !== 'object' || params === null || !('type' in params)) {
    return [];
  }
  const typeVal = (params as { type?: unknown }).type;
  if (typeof typeVal === 'string') return [typeVal.toLowerCase()];
  if (Array.isArray(typeVal)) {
    return typeVal
      .filter((v): v is string => typeof v === 'string')
      .map((v) => v.toLowerCase());
  }
  return [];
}

/** Extracts contact fields from an RFC 7095 jCard (RDAP vcardArray). */
export function parseVcardArray(vcardArray: readonly unknown[] | undefined): ExtractedVcard {
  if (!Array.isArray(vcardArray) || vcardArray.length < 2) {
    return {};
  }
  const entries: unknown = vcardArray[1];
  if (!Array.isArray(entries)) {
    return {};
  }

  let name: string | undefined;
  let organization: string | undefined;
  let email: string | undefined;
  let phone: string | undefined;
  let fax: string | undefined;
  let street: string[] | undefined;
  let city: string | undefined;
  let state: string | undefined;
  let postalCode: string | undefined;
  let country: string | undefined;

  for (const rawEntry of entries as readonly unknown[]) {
    if (!Array.isArray(rawEntry) || rawEntry.length < 4) continue;
    const key = typeof rawEntry[0] === 'string' ? rawEntry[0].toLowerCase() : '';
    const params: unknown = rawEntry[1];
    const value: unknown = rawEntry[3];

    switch (key) {
      case 'fn':
        if (!name) name = asNonEmptyString(value);
        break;
      case 'org':
        if (!organization) organization = asNonEmptyString(value);
        break;
      case 'email':
        if (!email) {
          const rawEmail = asNonEmptyString(value);
          if (rawEmail) email = rawEmail.replace(/^mailto:/i, '');
        }
        break;
      case 'tel': {
        const rawTel = asNonEmptyString(value);
        if (!rawTel) break;
        const normalizedTel = rawTel.replace(/^tel:/i, '');
        const types = getParamType(params);
        if (types.includes('fax')) {
          if (!fax) fax = normalizedTel;
        } else if (!phone) {
          phone = normalizedTel;
        }
        break;
      }
      case 'adr': {
        if (Array.isArray(value)) {
          // RFC 7095 adr: [pobox, ext, street, locality, region, postalCode, country]
          const parts = value as readonly unknown[];
          const streetParts = [parts[0], parts[1], parts[2]]
            .map(asNonEmptyString)
            .filter((s): s is string => s !== undefined);
          if (!street && streetParts.length > 0) street = streetParts;
          if (!city) city = asNonEmptyString(parts[3]);
          if (!state) state = asNonEmptyString(parts[4]);
          if (!postalCode) postalCode = asNonEmptyString(parts[5]);
          if (!country) country = asNonEmptyString(parts[6]);
        }
        if (
          !street &&
          typeof params === 'object' &&
          params !== null &&
          'label' in params &&
          typeof (params as { label?: unknown }).label === 'string'
        ) {
          const labelLines = (params as { label: string }).label
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter(Boolean);
          if (labelLines.length > 0) street = labelLines;
        }
        break;
      }
      default:
        break;
    }
  }

  return {
    ...(name !== undefined && { name }),
    ...(organization !== undefined && { organization }),
    ...(email !== undefined && { email }),
    ...(phone !== undefined && { phone }),
    ...(fax !== undefined && { fax }),
    ...(street !== undefined && { street }),
    ...(city !== undefined && { city }),
    ...(state !== undefined && { state }),
    ...(postalCode !== undefined && { postalCode }),
    ...(country !== undefined && { country }),
  };
}
