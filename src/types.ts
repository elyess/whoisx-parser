export type RecordKind = 'domain' | 'ip' | 'asn';

export type SourceProtocol = 'rdap' | 'whois';

export type RegistrationStatus =
  | 'registered'
  | 'available'
  | 'reserved'
  | 'redacted'
  | 'rate_limited'
  | 'error'
  | 'unknown';

export type ContactRole =
  | 'registrant'
  | 'admin'
  | 'tech'
  | 'billing'
  | 'abuse'
  | 'registrar'
  | 'other';

export interface ParsedContact {
  readonly role: ContactRole;
  readonly handle?: string;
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
  readonly isRedacted: boolean;
}

export interface ParsedRegistrar {
  readonly name?: string;
  readonly ianaId?: string;
  readonly url?: string;
  readonly whoisServer?: string;
  readonly abuseEmail?: string;
  readonly abusePhone?: string;
}

export interface ParsedNameserver {
  readonly host: string;
  readonly ipv4?: readonly string[];
  readonly ipv6?: readonly string[];
}

export interface ParsedDates {
  readonly created?: string;
  readonly updated?: string;
  readonly expires?: string;
  readonly transferred?: string;
  readonly raw: Readonly<Record<string, string>>;
}

export interface ParsedDnssec {
  readonly signed: boolean;
  readonly raw?: string;
}

export interface ParsedRecordBase {
  readonly kind: RecordKind;
  readonly protocol: SourceProtocol;
  readonly status: RegistrationStatus;
  readonly isAvailable: boolean;
  readonly isRateLimited: boolean;
  readonly isPrivacyProtected: boolean;
  readonly dates: ParsedDates;
  readonly contacts: readonly ParsedContact[];
  readonly notices: readonly string[];
  readonly warnings: readonly string[];
  /** Raw key-value fields extracted from WHOIS text (present when includeRawFields is true) */
  readonly rawFields?: Readonly<Record<string, readonly string[]>>;
}

export interface ParsedDomainRecord extends ParsedRecordBase {
  readonly kind: 'domain';
  readonly domain?: string;
  readonly unicodeDomain?: string;
  readonly tld?: string;
  readonly registryId?: string;
  readonly registrar?: ParsedRegistrar;
  readonly statuses: readonly string[];
  readonly rawStatuses: readonly string[];
  readonly nameservers: readonly ParsedNameserver[];
  readonly dnssec?: ParsedDnssec;
}

export interface ParsedIpRecord extends ParsedRecordBase {
  readonly kind: 'ip';
  readonly range?: string;
  readonly startAddress?: string;
  readonly endAddress?: string;
  readonly ipVersion?: 4 | 6;
  readonly cidrs: readonly string[];
  readonly netName?: string;
  readonly handle?: string;
  readonly parent?: string;
  readonly netType?: string;
  readonly organization?: string;
  readonly orgId?: string;
  readonly country?: string;
  readonly originAsns: readonly string[];
  readonly abuseEmails: readonly string[];
  readonly description: readonly string[];
}

export interface ParsedAsnRecord extends ParsedRecordBase {
  readonly kind: 'asn';
  readonly asn?: number;
  readonly asNumber?: string;
  readonly startAutnum?: number;
  readonly endAutnum?: number;
  readonly name?: string;
  readonly handle?: string;
  readonly organization?: string;
  readonly orgId?: string;
  readonly country?: string;
  readonly abuseEmails: readonly string[];
  readonly description: readonly string[];
}

export type ParsedRecord = ParsedDomainRecord | ParsedIpRecord | ParsedAsnRecord;

export interface ParseOptions {
  /** Force record kind instead of auto-detecting */
  readonly kind?: RecordKind;
  /** Optional TLD hint (e.g. 'uk', 'de', 'jp') to help disambiguate registry formats */
  readonly tld?: string;
  /** Optional source server hostname or URL hint */
  readonly source?: string;
  /** Include extracted raw WHOIS key-value map on the result (default: false) */
  readonly includeRawFields?: boolean;
}

/** Structural match for RFC 9083 RDAP objects (compatible with @elyessz/whoisx-client RdapResponse) */
export interface RdapInput {
  readonly objectClassName?: string;
  readonly handle?: string;
  readonly ldhName?: string;
  readonly unicodeName?: string;
  readonly status?: readonly string[];
  readonly rdapConformance?: readonly string[];
  readonly links?: readonly {
    readonly value?: string;
    readonly rel?: string;
    readonly href?: string;
    readonly type?: string;
    readonly title?: string;
  }[];
  readonly events?: readonly {
    readonly eventAction?: string;
    readonly eventActor?: string;
    readonly eventDate?: string;
  }[];
  readonly nameservers?: readonly {
    readonly objectClassName?: string;
    readonly ldhName?: string;
    readonly unicodeName?: string;
    readonly ipAddresses?: {
      readonly v4?: readonly string[];
      readonly v6?: readonly string[];
    };
  }[];
  readonly secureDNS?: {
    readonly zoneSigned?: boolean;
    readonly delegationSigned?: boolean;
    readonly maxSigLife?: number;
    readonly dsData?: readonly Record<string, unknown>[];
    readonly keyData?: readonly Record<string, unknown>[];
  };
  readonly entities?: readonly RdapEntityInput[];
  readonly notices?: readonly RdapNoticeInput[];
  readonly remarks?: readonly RdapNoticeInput[];
  readonly startAddress?: string;
  readonly endAddress?: string;
  readonly ipVersion?: string;
  readonly country?: string;
  readonly name?: string;
  readonly type?: string;
  readonly parentHandle?: string;
  readonly startAutnum?: number;
  readonly endAutnum?: number;
  readonly cidr0_cidrs?: readonly {
    readonly v4prefix?: string;
    readonly v6prefix?: string;
    readonly length?: number;
  }[];
  readonly [key: string]: unknown;
}

export interface RdapEntityInput {
  readonly objectClassName?: string;
  readonly handle?: string;
  readonly roles?: readonly string[];
  readonly vcardArray?: readonly unknown[];
  readonly publicIds?: readonly {
    readonly type?: string;
    readonly identifier?: string;
  }[];
  readonly entities?: readonly RdapEntityInput[];
  readonly links?: readonly {
    readonly rel?: string;
    readonly href?: string;
  }[];
  readonly status?: readonly string[];
}

export interface RdapNoticeInput {
  readonly title?: string;
  readonly type?: string;
  readonly description?: readonly string[];
}

/** Structural match for @elyessz/whoisx-client LookupResult */
export interface ClientLookupResultLike {
  readonly query?: string;
  readonly normalizedQuery?: string;
  readonly kind?: 'domain' | 'ipv4' | 'ipv6' | 'ip-cidr' | 'asn';
  readonly protocol: 'rdap' | 'whois';
  readonly tld?: string;
  readonly raw: string;
  readonly rdap?: RdapInput;
  readonly source?: string;
}

export type ParseInput = string | RdapInput | ClientLookupResultLike;
