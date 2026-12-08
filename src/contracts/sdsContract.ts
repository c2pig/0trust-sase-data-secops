/**
 * Workbench 4 · SASE, Data Security & SecOps SOAR — shared contract (SPA + Cloud Run + Pages fallback).
 * Consolidates legacy Lab 5 (sase-tunnel), Lab 6 (secops-soar) and Lab 7 (data-byok).
 */
export const LAB_SLUG = 'sase-data-secops';
export const API_PREFIX = '/api/sase-data-secops';
export const KV_KEY_PREFIX = 'lab:sase-data-secops:';
export const SESSION_TTL_SECONDS = 3600;

// ───────────────────────── Personas ─────────────────────────
export const PERSONAS = {
  samira: { name: 'Samira Al-Mansoor', role: 'Finance Analyst · Remote', email: 'samira.almansoor@fincore.example' },
  meiling: { name: 'Mei-Ling Tan', role: 'Customer Onboarding (KYC) · APAC', email: 'meiling.tan@fincore.example' },
  devon: { name: 'Devon Park', role: 'BI / LLM Analyst', email: 'devon.park@fincore.example' },
  tyler: { name: 'Tyler Brooks', role: 'Treasury Ops · Tokyo', email: 'tyler.brooks@fincore.example' },
  actor: { name: 'External Actor', role: 'Untrusted Internet · AS203020 / AS37148', email: 'n/a' }
} as const;
/** Right-pane (security) personas, one per control-plane product. */
export const SEC_PERSONAS = {
  netsec: { name: 'Carlos Mendez', role: 'NetSec Engineer', product: 'Cloudflare One (Access + Gateway DNS)' },
  dpo: { name: 'Elena Rostova', role: 'Data Protection Officer', product: 'Cloud DLP + KMS BYOK Vault' },
  soc: { name: 'Amina Diallo', role: 'SOC Analyst', product: 'Splunk ES + Tines SOAR Storyboard' }
} as const;
export type PersonaId = keyof typeof PERSONAS;

// ───────────────────────── Security policies (right pane only) ─────────────────────────
export interface SasePolicies {
  /** Cloudflare Access device-posture rule: WARP connected + disk encryption + supported OS. */
  requireDevicePosture: boolean;
  /** Cloudflare Gateway DNS policy: sinkhole the "Unapproved AI / data upload" category. */
  sinkholeShadowAi: boolean;
}
export interface DataPolicies {
  /** Cloud DLP content.inspect blocks credentials (AWS access keys) at the KYC intake. */
  inspectSecrets: boolean;
  /** Cloud DLP content.deidentify (CRYPTO_DETERMINISTIC) tokenizes PII before BI / LLM reads. */
  deidentifyPii: boolean;
}
export type KeyScope = 'shared-platform-kek' | 'per-tenant-kek';
export type SigmaRuleId = 'IMPOSSIBLE_TRAVEL' | 'CREDENTIAL_STUFFING' | 'CANARY_ACCESS';
export interface DetectionPolicies {
  enabled: Record<SigmaRuleId, boolean>;
}
export interface Policies {
  sase: SasePolicies;
  data: DataPolicies;
  detection: DetectionPolicies;
}
export const DEFAULT_POLICIES: Policies = {
  sase: { requireDevicePosture: false, sinkholeShadowAi: false },
  data: { inspectSecrets: false, deidentifyPii: false },
  detection: { enabled: { IMPOSSIBLE_TRAVEL: false, CREDENTIAL_STUFFING: false, CANARY_ACCESS: false } }
};

// ───────────────────────── M1 · SASE ─────────────────────────
export type DeviceId = 'managed-warp' | 'byod';
export interface DevicePosture {
  id: DeviceId;
  label: string;
  warpConnected: boolean;
  diskEncrypted: boolean;
  osVersion: string;
  osSupported: boolean;
  managed: boolean;
}
export const DEVICES: Record<DeviceId, DevicePosture> = {
  'managed-warp': { id: 'managed-warp', label: 'Managed MacBook (WARP + MDM)', warpConnected: true, diskEncrypted: true, osVersion: 'macOS 15.4', osSupported: true, managed: true },
  byod: { id: 'byod', label: 'Personal Windows laptop (BYOD)', warpConnected: false, diskEncrypted: false, osVersion: 'Windows 10 21H2', osSupported: false, managed: false }
};
export const DNS_QUERIES = ['api.github.com', 'shadow-llm-upload.example'] as const;
export type DnsQuery = (typeof DNS_QUERIES)[number];
export const PRIVATE_ORIGIN_HOST = 'erp.fincore.internal';

export interface AccessLogEntry {
  id: string;
  at: string;
  device: DeviceId;
  host: string;
  httpStatus: number;
  outcomeCode: string;
  postureFailures: string[];
  tunnelTokenIssued: boolean;
  originStatus: number | null;
}
export interface DnsLogEntry {
  id: string;
  at: string;
  device: DeviceId;
  query: DnsQuery;
  rcode: 'NOERROR' | 'NXDOMAIN';
  answer: string;
  category: string;
  policy: 'allow' | 'block-sinkhole';
}

// ───────────────────────── M2 · DLP ─────────────────────────
export type KycFixtureId = 'kyc_clean' | 'kyc_aws_key';
export interface KycRecordInput {
  fullName: string;
  email: string;
  phone: string;
  nationalId: string;
  notes: string;
}
export const KYC_FIXTURES: Record<KycFixtureId, { label: string; category: 'good' | 'bad'; record: KycRecordInput }> = {
  kyc_clean: {
    label: 'Normal KYC onboarding (Aiko Watanabe)',
    category: 'good',
    record: { fullName: 'Aiko Watanabe', email: 'aiko.watanabe@example.jp', phone: '+81-90-5550-1234', nationalId: 'JP-4410-2287-9921', notes: 'Corporate treasury account, Tokyo branch.' }
  },
  kyc_aws_key: {
    label: 'KYC with pasted AWS access key in notes',
    category: 'bad',
    record: {
      fullName: 'Rahul Menon',
      email: 'rahul.menon@example.in',
      phone: '+91-98-5550-7788',
      nationalId: 'IN-7720-1183-4410',
      notes: 'Integration creds for the statement export: AKIA4Q7ZJ3XLMN2PQRST / wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY'
    }
  }
};
export const PII_FIELDS = ['fullName', 'email', 'phone', 'nationalId'] as const;
export type PiiField = (typeof PII_FIELDS)[number];

export interface DlpFinding {
  infoType: string;
  likelihood: string;
  quote: string;
}
export type DlpMode = 'gcp-cloud-dlp' | 'deterministic-sandbox';
export interface StoredKycRecord {
  id: string;
  at: string;
  fixtureId: KycFixtureId;
  /** What the BI / LLM analyst is allowed to see (tokenized when deidentifyPii is on). */
  analystView: Record<PiiField, string> & { notes: string };
  tokenized: boolean;
  dlpMode: DlpMode;
}
export interface KycSubmitResult {
  httpStatus: number;
  outcomeCode: string;
  message: string;
  findings: DlpFinding[];
  dlpMode: DlpMode;
  record: StoredKycRecord | null;
}

// ───────────────────────── M3 · BYOK vault ─────────────────────────
export const TENANTS = ['tenant-apac-01', 'tenant-emea-99', 'tenant-amer-42'] as const;
export type TenantId = (typeof TENANTS)[number];
export const TENANT_LABELS: Record<TenantId, string> = {
  'tenant-apac-01': 'APAC · Singapore',
  'tenant-emea-99': 'EMEA · Frankfurt',
  'tenant-amer-42': 'AMER · Virginia'
};
export type KmsMode = 'gcp-cloud-kms' | 'sandbox-aes-kw';
export interface TenantKeyState {
  tenantId: TenantId;
  /** KEK id this tenant's DEKs are wrapped under (shared or per tenant). */
  kekId: string;
  status: 'ENABLED' | 'DESTROYED';
  destroyedAt?: string;
}
export interface WrappedKek {
  kekId: string;
  /** AES-KW-256 KEK, itself encrypted by the KMS root key (Cloud KMS encrypt or sandbox AES-KW). */
  wrappedKeyB64: string | null;
  rootMode: KmsMode;
  status: 'ENABLED' | 'DESTROYED';
}
export interface EncryptedRecord {
  tenantId: TenantId;
  recordId: string;
  kekId: string;
  wrappedDekB64: string;
  ivB64: string;
  ciphertextB64: string;
}
export interface VaultState {
  keyScope: KeyScope;
  generation: number;
  keks: WrappedKek[];
  tenants: Record<TenantId, TenantKeyState>;
  records: EncryptedRecord[];
}
export interface ErasureRequest {
  id: string;
  at: string;
  tenantId: TenantId;
  requestedBy: string;
  status: 'PENDING_DPO' | 'SHREDDED';
  shreddedAt?: string;
  certificate?: ShredCertificate;
}
export interface ShredCertificate {
  jws: string;
  kid: string;
  signer: 'gcp-cloud-kms' | 'ephemeral-p256-sandbox';
  kekId: string;
  tenantsAffected: TenantId[];
}
export interface TenantReadResult {
  tenantId: TenantId;
  httpStatus: number;
  outcomeCode: string;
  plaintextPreview: string | null;
}

// ───────────────────────── M4 · SIEM / SOAR ─────────────────────────
export interface AuthEvent {
  id: string;
  at: string;
  user: string;
  src_ip: string;
  src_asn: string;
  geo_country: string;
  geo_city: string;
  action: 'login' | 'file_read' | 'api_call';
  outcome: 'success' | 'failure';
  object?: string;
  session_ref: string;
  httpStatus: number;
}
export interface SigmaAlert {
  id: string;
  at: string;
  ruleId: SigmaRuleId;
  title: string;
  severity: 'high' | 'critical';
  user: string;
  src_asn: string;
  session_refs: string[];
  matchedEventIds: string[];
  status: 'NEW' | 'CONTAINED';
  incidentId?: string;
}
export type SoarMode = 'tines-live' | 'local-soar-fallback';
export interface SoarIncident {
  id: string;
  at: string;
  alertId: string;
  ruleId: SigmaRuleId;
  actions: Array<{ name: 'CAEP_SESSION_REVOKE' | 'WAF_ASN_BLOCK'; target: string; result: 'applied' }>;
  mode: SoarMode;
  storyRunGuid: string;
  callbackVerified: boolean;
  fallbackReason?: string;
}
export type ActorActionId = 'credential_stuffing' | 'impossible_travel' | 'canary_read' | 'attacker_api_call';
export type TylerActionId = 'tokyo_login' | 'tokyo_dashboard';
export const ACTOR_ACTIONS: Array<{ id: ActorActionId; label: string; detail: string }> = [
  { id: 'credential_stuffing', label: 'Replay leaked credential list', detail: '24 failed logins + 1 hit against tyler.brooks from AS-203020 (Frankfurt VPS)' },
  { id: 'impossible_travel', label: 'Sign in as Tyler from Lagos', detail: 'Valid stolen password, 4 min after Tyler signed in from Tokyo (AS-37148)' },
  { id: 'canary_read', label: 'Read finance share', detail: 'GET /finance/canary-payroll-2026.xlsx with the hijacked session' },
  { id: 'attacker_api_call', label: 'Call treasury API with hijacked session', detail: 'POST /treasury/payments from the attacker session' }
];
export const TYLER_ACTIONS: Array<{ id: TylerActionId; label: string; detail: string }> = [
  { id: 'tokyo_login', label: 'Sign in from Tokyo office', detail: 'Normal corporate login (AS-2516 KDDI, Tokyo)' },
  { id: 'tokyo_dashboard', label: 'Open treasury dashboard', detail: 'Normal API traffic from the Tokyo session' }
];

// ───────────────────────── Telemetry & missions ─────────────────────────
export type EventSource = 'samira' | 'meiling' | 'devon' | 'tyler' | 'actor' | 'security' | 'soar';
export interface TelemetryEvent {
  id: string;
  at: string;
  source: EventSource;
  category: 'good' | 'bad' | 'info';
  kind: string;
  title: string;
  httpStatus: number;
  outcomeCode: string;
  traceparent: string;
  detail: Record<string, unknown>;
}
export interface MissionAudit {
  m1: { byodDenied403: boolean; shadowAiSinkholed: boolean; managedAllowed200: boolean; githubResolved: boolean; passed: boolean };
  m2: { secretBlocked403: boolean; cleanKycTokenized200: boolean; analystZeroRawPii: boolean; passed: boolean };
  m3: { apacShredded410: boolean; siblingsStill200: boolean; perTenantIsolation: boolean; passed: boolean };
  m4: { sigmaAlertFired: boolean; soarContained: boolean; tokyoStill200: boolean; passed: boolean };
}
export const EMPTY_AUDIT: MissionAudit = {
  m1: { byodDenied403: false, shadowAiSinkholed: false, managedAllowed200: false, githubResolved: false, passed: false },
  m2: { secretBlocked403: false, cleanKycTokenized200: false, analystZeroRawPii: false, passed: false },
  m3: { apacShredded410: false, siblingsStill200: false, perTenantIsolation: false, passed: false },
  m4: { sigmaAlertFired: false, soarContained: false, tokyoStill200: false, passed: false }
};

export interface SdsSessionState {
  sessionId: string;
  policies: Policies;
  accessLog: AccessLogEntry[];
  dnsLog: DnsLogEntry[];
  kycRecords: StoredKycRecord[];
  vault: VaultState;
  erasures: ErasureRequest[];
  authLog: AuthEvent[];
  alerts: SigmaAlert[];
  incidents: SoarIncident[];
  /** Containment state enforced at the edge for this session. */
  containment: { revokedSessionRefs: string[]; blockedAsns: string[] };
  events: TelemetryEvent[];
  missionAudit: MissionAudit;
  updatedAt: string;
}

export function cloneDefaultPolicies(): Policies {
  return JSON.parse(JSON.stringify(DEFAULT_POLICIES)) as Policies;
}
