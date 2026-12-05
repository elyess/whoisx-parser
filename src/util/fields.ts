export interface ExtractedFields {
  /** Normalized lowercased key -> ordered non-empty values */
  readonly fields: Map<string, string[]>;
  /** Indented multi-line sections (Nominet .uk, EURid .eu, NIC.it, DNS.be) */
  readonly blocks: Map<string, string[]>;
  /** Comment / banner lines (%, #, >>>) useful for abuse notices or warnings */
  readonly notices: string[];
}

const KEY_VALUE_RE = /^([A-Za-z0-9][A-Za-z0-9\s./_-]{0,55}?)\s*:\s*(.*)$/;
const BRACKET_KEY_RE = /^\[([^\]]{1,55})\]\s+(.+)$/;
const DOT_LEADER_KEY_RE = /^([A-Za-z][A-Za-z0-9\s/-]{1,45}?)\.{2,}:\s*(.*)$/;

function normalizeKey(raw: string): string {
  return raw.trim().toLowerCase().replace(/\s+/g, ' ');
}

function addMapValue(map: Map<string, string[]>, key: string, value: string): void {
  const trimmed = value.trim();
  if (!trimmed) return;
  const list = map.get(key);
  if (list) {
    list.push(trimmed);
  } else {
    map.set(key, [trimmed]);
  }
}

/**
 * Tokenizes raw WHOIS text into normalized key-value pairs, indented block sections,
 * and banner/comment lines. Handles ICANN "Key: Val", JPRS "[Key] Val", dot-leader
 * "Key....: Val", and Nominet/EURid indented multi-line blocks.
 */
export function extractWhoisFields(rawText: string): ExtractedFields {
  const fields = new Map<string, string[]>();
  const blocks = new Map<string, string[]>();
  const notices: string[] = [];

  const lines = rawText.replace(/\r\n?/g, '\n').split('\n');
  let activeBlock: string | undefined;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();

    if (!trimmed) {
      activeBlock = undefined;
      continue;
    }

    // Banner/footer lines (e.g. ">>> Last update of whois database: ...")
    if (trimmed.startsWith('>>>') || trimmed.startsWith('<<<')) {
      notices.push(trimmed);
      activeBlock = undefined;
      continue;
    }

    // Comment lines (% or #), keep abuse contact comments and short notices
    if (trimmed.startsWith('%') || trimmed.startsWith('#')) {
      const stripped = trimmed.replace(/^[%#]+\s*/, '').trim();
      if (stripped) {
        notices.push(stripped);
      }
      continue;
    }

    const isIndented = /^[ \t]+/.test(rawLine);

    // Handle indented continuation lines inside Nominet/EURid/IT/BE/PL section headers
    if (isIndented && activeBlock) {
      addMapValue(blocks, activeBlock, trimmed);
      // Skip bare IPv6 literals (e.g. "2001:db8::1") and bare URLs ("https://...")
      const isIpv6Literal =
        /^[0-9a-f:]+$/i.test(trimmed) && (trimmed.match(/:/g)?.length ?? 0) >= 2;
      const nestedKv = isIpv6Literal ? null : KEY_VALUE_RE.exec(trimmed);
      if (nestedKv?.[1] && nestedKv[2] !== undefined && nestedKv[2].trim()) {
        const nestedKey = normalizeKey(nestedKv[1]);
        const nestedVal = nestedKv[2].trim();
        if (!((nestedKey === 'http' || nestedKey === 'https') && nestedVal.startsWith('//'))) {
          addMapValue(fields, nestedKey, nestedVal);
          addMapValue(fields, `${activeBlock}.${nestedKey}`, nestedVal);
        }
      }
      continue;
    }

    // JPRS bracket syntax: "[Domain Name] EXAMPLE.JP"
    const bracketMatch = BRACKET_KEY_RE.exec(trimmed);
    if (bracketMatch?.[1] && bracketMatch[2]) {
      activeBlock = undefined;
      addMapValue(fields, normalizeKey(bracketMatch[1]), bracketMatch[2]);
      continue;
    }

    // Dot-leader syntax: "Domain Name.......: example.com"
    const dotMatch = DOT_LEADER_KEY_RE.exec(trimmed);
    if (dotMatch?.[1] && dotMatch[2] !== undefined) {
      const key = normalizeKey(dotMatch[1]);
      if (dotMatch[2].trim()) {
        activeBlock = undefined;
        addMapValue(fields, key, dotMatch[2]);
      } else {
        activeBlock = key;
      }
      continue;
    }

    // Standard "Key: Value" or section header "Section Name:"
    const kvMatch = KEY_VALUE_RE.exec(trimmed);
    if (kvMatch?.[1] && kvMatch[2] !== undefined) {
      const key = normalizeKey(kvMatch[1]);
      const val = kvMatch[2].trim();

      // Ignore URLs accidentally matching "http: //..." or "https: //..."
      if ((key === 'http' || key === 'https') && val.startsWith('//')) {
        continue;
      }

      if (val) {
        // Some registries (e.g. .pl "nameservers: ns1.example.pl.") put the first item inline
        // and continue indented items on following lines
        addMapValue(fields, key, val);
        if (
          key === 'nameservers' ||
          key === 'name servers' ||
          key === 'nserver' ||
          key === 'registrant' ||
          key === 'registrar'
        ) {
          addMapValue(blocks, key, val);
          activeBlock = key;
        } else {
          activeBlock = undefined;
        }
      } else {
        activeBlock = key;
      }
      continue;
    }

    // Plain section headers without colons (e.g. NIC.it "Registrar", "Nameservers", "Registrant")
    if (!isIndented && /^[A-Za-z][A-Za-z\s]{1,30}$/.test(trimmed)) {
      activeBlock = normalizeKey(trimmed);
    }
  }

  return { fields, blocks, notices };
}

export function firstField(
  fields: ReadonlyMap<string, readonly string[]>,
  keys: readonly string[],
): string | undefined {
  for (const key of keys) {
    const vals = fields.get(key);
    if (vals && vals.length > 0 && vals[0]) {
      return vals[0];
    }
  }
  return undefined;
}

export function allFields(
  fields: ReadonlyMap<string, readonly string[]>,
  keys: readonly string[],
): string[] {
  const result: string[] = [];
  for (const key of keys) {
    const vals = fields.get(key);
    if (vals) {
      result.push(...vals);
    }
  }
  return result;
}

export function fieldsToRecord(
  fields: ReadonlyMap<string, readonly string[]>,
): Record<string, readonly string[]> {
  const out: Record<string, readonly string[]> = {};
  for (const [k, v] of fields.entries()) {
    out[k] = [...v];
  }
  return out;
}

export function dedupeStrings(values: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const v of values) {
    const trimmed = v.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}
