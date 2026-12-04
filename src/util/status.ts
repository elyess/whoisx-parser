import type { RegistrationStatus } from '../types.js';

// Maps RDAP spaced statuses and common registry labels onto canonical EPP status names
const EPP_STATUS_MAP: Readonly<Record<string, string>> = {
  ok: 'ok',
  active: 'ok',
  inactive: 'inactive',
  'add period': 'addPeriod',
  addperiod: 'addPeriod',
  'auto renew period': 'autoRenewPeriod',
  autorenewperiod: 'autoRenewPeriod',
  'client delete prohibited': 'clientDeleteProhibited',
  clientdeleteprohibited: 'clientDeleteProhibited',
  'client hold': 'clientHold',
  clienthold: 'clientHold',
  'client renew prohibited': 'clientRenewProhibited',
  clientrenewprohibited: 'clientRenewProhibited',
  'client transfer prohibited': 'clientTransferProhibited',
  clienttransferprohibited: 'clientTransferProhibited',
  'client update prohibited': 'clientUpdateProhibited',
  clientupdateprohibited: 'clientUpdateProhibited',
  'pending create': 'pendingCreate',
  pendingcreate: 'pendingCreate',
  'pending delete': 'pendingDelete',
  pendingdelete: 'pendingDelete',
  'pending renew': 'pendingRenew',
  pendingrenew: 'pendingRenew',
  'pending restore': 'pendingRestore',
  pendingrestore: 'pendingRestore',
  'pending transfer': 'pendingTransfer',
  pendingtransfer: 'pendingTransfer',
  'pending update': 'pendingUpdate',
  pendingupdate: 'pendingUpdate',
  'redemption period': 'redemptionPeriod',
  redemptionperiod: 'redemptionPeriod',
  'renew period': 'renewPeriod',
  renewperiod: 'renewPeriod',
  'server delete prohibited': 'serverDeleteProhibited',
  serverdeleteprohibited: 'serverDeleteProhibited',
  'server hold': 'serverHold',
  serverhold: 'serverHold',
  'server renew prohibited': 'serverRenewProhibited',
  serverrenewprohibited: 'serverRenewProhibited',
  'server transfer prohibited': 'serverTransferProhibited',
  servertransferprohibited: 'serverTransferProhibited',
  'server update prohibited': 'serverUpdateProhibited',
  serverupdateprohibited: 'serverUpdateProhibited',
  'transfer period': 'transferPeriod',
  transferperiod: 'transferPeriod',
  'server transfer prohibited.': 'serverTransferProhibited',
};

const AVAILABLE_PATTERNS: readonly RegExp[] = [
  /^\s*no\s+match\s+for\b/im,
  /^\s*no\s+match\b/im,
  /^\s*not\s+found\.?\s*$/im,
  /^\s*domain\s+not\s+found\b/im,
  /^\s*the\s+queried\s+object\s+does\s+not\s+exist/im,
  /^\s*no\s+data\s+found\b/im,
  /^\s*no\s+object\s+found\b/im,
  /^\s*object\s+does\s+not\s+exist\b/im,
  /^\s*no\s+entries\s+found\b/im,
  /^\s*%\s*error:\s*101:\s*no\s+entries\s+found/im,
  /^\s*status\s*:\s*free\s*$/im,
  /^\s*status\s*:\s*available\s*$/im,
  /^\s*status\s*:\s*not\s+registered\s*$/im,
  /^\s*this\s+domain\s+name\s+has\s+not\s+been\s+registered/im,
  /^\s*no\s+information\s+available\s+about\s+domain\s+name/im,
  /^\s*nothing\s+found\s+for\s+this\s+query/im,
  /^\s*is\s+free\s*$/im,
  /^\s*domain\s+\S+\s+not\s+found/im,
  /^\s*no\s+such\s+domain\b/im,
  /^\s*%\s*no\s+entries\s+found\s+for\s+the\s+selected\s+source/im,
  /^\s*not\s+registered\s*$/im,
  /^\s*the\s+requested\s+domain\s+was\s+not\s+found/im,
];

const RESERVED_PATTERNS: readonly RegExp[] = [
  /^\s*status\s*:\s*reserved\b/im,
  /\breserved\s+by\s+(?:the\s+)?registry\b/im,
  /^\s*this\s+domain\s+is\s+reserved\b/im,
];

const RATE_LIMIT_PATTERNS: readonly RegExp[] = [
  /\brate\s+limit(?:ed|ing)?\b/i,
  /\bquota\s+exceeded\b/i,
  /\btoo\s+many\s+(?:requests|queries)\b/i,
  /\bquery\s+limit\s+exceeded\b/i,
  /\baccess\s+control\s+limit\s+exceeded\b/i,
  /\bnumber\s+of\s+allowed\s+queries\s+exceeded\b/i,
  /\bplease\s+try\s+again\s+later\b/i,
  /\bconnection\s+limit\s+exceeded\b/i,
  /\bexcessive\s+querying\b/i,
];

const PRIVACY_PATTERNS: readonly RegExp[] = [
  /\bredacted\s+for\s+privacy\b/i,
  /\bdata\s+protected\b/i,
  /\bstatutory\s+masking\s+enabled\b/i,
  /\bwhoisguard\b/i,
  /\bdomains\s+by\s+proxy\b/i,
  /\bprivacyguardian\b/i,
  /\bcontact\s+privacy\b/i,
  /\bwithheld\s+for\s+privacy\b/i,
  /\bidentity\s+protect(?:ion)?\b/i,
  /\bwhois\s+privacy\b/i,
  /\bregistration\s+private\b/i,
  /\bnot\s+disclosed\b/i,
  /\bselect\s+request\s+email\s+form\b/i,
];

/** Normalizes an ICANN EPP or RDAP status string (e.g. "client transfer prohibited https://..." -> "clientTransferProhibited"). */
export function normalizeEppStatus(raw: string): string {
  const withoutUrl = raw.replace(/\s+https?:\/\/\S+/gi, '').trim();
  const stripped = withoutUrl.replace(/\s*\([^)]*\)\s*$/, '').trim();
  const key = stripped.toLowerCase().replace(/\s+/g, ' ');
  return EPP_STATUS_MAP[key] ?? stripped;
}

export function isRedactedValue(value: string | undefined): boolean {
  if (!value) return false;
  return PRIVACY_PATTERNS.some((re) => re.test(value));
}

export function detectAvailability(text: string): boolean {
  // DNS Belgium uses "Status: NOT AVAILABLE" to mean registered, never treat that as available
  if (/^\s*status\s*:\s*not\s+available\s*$/im.test(text)) {
    return false;
  }
  return AVAILABLE_PATTERNS.some((re) => re.test(text));
}

export function detectRateLimit(text: string): boolean {
  return RATE_LIMIT_PATTERNS.some((re) => re.test(text));
}

export function detectReserved(text: string): boolean {
  return RESERVED_PATTERNS.some((re) => re.test(text));
}

export function detectPrivacyProtected(text: string): boolean {
  return PRIVACY_PATTERNS.some((re) => re.test(text));
}

export function classifyRegistrationStatus(params: {
  readonly isAvailable: boolean;
  readonly isRateLimited: boolean;
  readonly isReserved: boolean;
  readonly hasRecordData: boolean;
  readonly isPrivacyProtected: boolean;
}): RegistrationStatus {
  if (params.isRateLimited) return 'rate_limited';
  if (params.isAvailable) return 'available';
  if (params.isReserved) return 'reserved';
  if (params.hasRecordData) return 'registered';
  if (params.isPrivacyProtected) return 'redacted';
  return 'unknown';
}
