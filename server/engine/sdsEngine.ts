import { withModuleSync, type StateStore } from '@c2pig/lab-runtime';
import {
  EMPTY_AUDIT,
  KV_KEY_PREFIX,
  KYC_FIXTURES,
  PERSONAS,
  PII_FIELDS,
  SESSION_TTL_SECONDS,
  TENANTS,
  cloneDefaultPolicies,
  type ActorActionId,
  type AuthEvent,
  type DeviceId,
  type DnsQuery,
  type ErasureRequest,
  type KeyScope,
  type KycFixtureId,
  type KycSubmitResult,
  type Policies,
  type SdsSessionState,
  type SigmaAlert,
  type SigmaRuleId,
  type SoarIncident,
  type StoredKycRecord,
  type TelemetryEvent,
  type TenantId,
  type TenantReadResult,
  type TylerActionId
} from '../../src/contracts/sdsContract.ts';
import { deidentifyPii, inspectText, type DlpEnv } from '../../services/dlp/dlp.ts';
import type { KmsEnv, ShredSigner } from '../../services/kms/signer.ts';
import { provisionVault, readTenant, shredTenantKek } from '../../services/kms/vault.ts';
import { accessPrivateApp, privateOrigin, resolveDns, type SaseEnv } from '../../services/sase/sase.ts';
import { evaluateCorrelation, matchRule, type LogEvent } from '../../services/sigma/engine.ts';
import { BASE_RULES, CORRELATIONS } from '../../services/sigma/rules.ts';
import { dispatchTinesStory, type SoarEnv } from '../../services/soar/tines.ts';
import { rid } from '../../services/shared/crypto.ts';

export { KV_KEY_PREFIX, SESSION_TTL_SECONDS };
export type SdsEnv = KmsEnv & DlpEnv & SaseEnv & SoarEnv;

export interface EngineDeps {
  env: SdsEnv;
  signer: ShredSigner;
  fetchImpl?: typeof fetch;
}

const MAX_EVENTS = 80;
const MAX_LOG = 40;
const MAX_AUTH = 200;

export function buildKvKey(sessionId: string): string {
  return `${KV_KEY_PREFIX}${sessionId.replace(/[^a-zA-Z0-9._:-]/g, '_').slice(0, 128) || 'default'}`;
}

// Synthetic network identities (documentation / reserved ranges only).
const NET = {
  tokyo: { src_ip: '198.51.100.24', src_asn: 'AS2516', geo_country: 'JP', geo_city: 'Tokyo' },
  stuffing: { src_ip: '203.0.113.77', src_asn: 'AS203020', geo_country: 'DE', geo_city: 'Frankfurt' },
  lagos: { src_ip: '192.0.2.150', src_asn: 'AS37148', geo_country: 'NG', geo_city: 'Lagos' }
};
const TYLER = PERSONAS.tyler.email;
const TOKYO_SESSION = 'sess-tyler-tokyo';

function authEvent(e: Omit<AuthEvent, 'id' | 'at'> & { at?: string }): AuthEvent {
  return { id: rid('auth'), at: e.at ?? new Date().toISOString(), ...e };
}

export async function createDefaultSessionState(sessionId: string, deps: EngineDeps): Promise<SdsSessionState> {
  const t0 = Date.now() - 4 * 60_000;
  return {
    sessionId,
    policies: cloneDefaultPolicies(),
    accessLog: [],
    dnsLog: [],
    kycRecords: [],
    vault: await provisionVault(deps.env, sessionId, 'shared-platform-kek', 1),
    erasures: [],
    // Baseline: Tyler's normal Tokyo morning (200s) so detections run amid benign traffic.
    authLog: [
      authEvent({ at: new Date(t0).toISOString(), user: TYLER, ...NET.tokyo, action: 'login', outcome: 'success', session_ref: TOKYO_SESSION, httpStatus: 200 }),
      authEvent({ at: new Date(t0 + 30_000).toISOString(), user: TYLER, ...NET.tokyo, action: 'api_call', outcome: 'success', object: '/treasury/dashboard', session_ref: TOKYO_SESSION, httpStatus: 200 })
    ],
    alerts: [],
    incidents: [],
    containment: { revokedSessionRefs: [], blockedAsns: [] },
    events: [],
    missionAudit: JSON.parse(JSON.stringify(EMPTY_AUDIT)),
    updatedAt: new Date().toISOString()
  };
}

export async function loadSessionState(kv: StateStore | undefined, sessionId: string, deps: EngineDeps): Promise<SdsSessionState> {
  const raw = kv ? await kv.get(buildKvKey(sessionId)) : null;
  if (raw) {
    try {
      const parsed = JSON.parse(raw) as SdsSessionState;
      if (parsed?.policies?.sase && parsed.vault?.tenants && parsed.missionAudit?.m4 && Array.isArray(parsed.authLog)) return parsed;
    } catch {
      /* fall through */
    }
  }
  return createDefaultSessionState(sessionId, deps);
}

export async function saveSessionState(kv: StateStore | undefined, state: SdsSessionState): Promise<void> {
  if (!kv) return;
  state.updatedAt = new Date().toISOString();
  await kv.put(buildKvKey(state.sessionId), JSON.stringify(state), { expirationTtl: SESSION_TTL_SECONDS });
}

function pushEvent(state: SdsSessionState, e: Omit<TelemetryEvent, 'id' | 'at'>): TelemetryEvent {
  const event: TelemetryEvent = { id: rid('evt'), at: new Date().toISOString(), ...e };
  state.events = [event, ...state.events].slice(0, MAX_EVENTS);
  return event;
}

const rawPiiValues = () =>
  Object.values(KYC_FIXTURES).flatMap((f) => [...PII_FIELDS.map((k) => f.record[k]), 'AKIA4Q7ZJ3XLMN2PQRST']);

function analystViewHasRawPii(records: StoredKycRecord[]): boolean {
  const raw = rawPiiValues();
  return records.some((r) => Object.values(r.analystView).some((v) => raw.some((p) => v.includes(p))));
}

function recompute(state: SdsSessionState): void {
  const { m1, m2, m3, m4 } = state.missionAudit;
  const p = state.policies;
  m1.passed = m1.byodDenied403 && m1.shadowAiSinkholed && m1.managedAllowed200 && m1.githubResolved && p.sase.requireDevicePosture && p.sase.sinkholeShadowAi;
  m2.passed = m2.secretBlocked403 && m2.cleanKycTokenized200 && m2.analystZeroRawPii && p.data.inspectSecrets && p.data.deidentifyPii;
  m3.perTenantIsolation = state.vault.keyScope === 'per-tenant-kek';
  m3.passed = m3.apacShredded410 && m3.siblingsStill200 && m3.perTenantIsolation;
  m4.passed = m4.sigmaAlertFired && m4.soarContained && m4.tokyoStill200;
}

// ═════════════════════════ Security role (right pane): configuration only ═════════════════════════
export interface PolicyPatch {
  sase?: Partial<Policies['sase']>;
  data?: Partial<Policies['data']>;
  detection?: { enabled?: Partial<Record<SigmaRuleId, boolean>> };
}

export async function updatePolicies(state: SdsSessionState, patch: PolicyPatch, traceparent: string, deps: EngineDeps): Promise<SdsSessionState> {
  const changed: string[] = [];
  for (const k of ['requireDevicePosture', 'sinkholeShadowAi'] as const) {
    const v = patch.sase?.[k];
    if (typeof v === 'boolean' && v !== state.policies.sase[k]) { state.policies.sase[k] = v; changed.push(`sase.${k}=${v}`); }
  }
  for (const k of ['inspectSecrets', 'deidentifyPii'] as const) {
    const v = patch.data?.[k];
    if (typeof v === 'boolean' && v !== state.policies.data[k]) { state.policies.data[k] = v; changed.push(`data.${k}=${v}`); }
  }
  for (const k of ['IMPOSSIBLE_TRAVEL', 'CREDENTIAL_STUFFING', 'CANARY_ACCESS'] as const) {
    const v = patch.detection?.enabled?.[k];
    if (typeof v === 'boolean' && v !== state.policies.detection.enabled[k]) { state.policies.detection.enabled[k] = v; changed.push(`sigma.${k}=${v}`); }
  }
  for (const c of changed) {
    pushEvent(state, { source: 'security', category: 'info', kind: 'POLICY_CHANGE', title: `Policy ${c}`, httpStatus: 200, outcomeCode: 'POLICY_UPDATED', traceparent, detail: { change: c } });
  }

  // Retroactive data-at-rest hygiene when DLP controls are switched on (a DLP job over the existing BI dataset).
  if (changed.includes('data.inspectSecrets=true')) {
    const kept: StoredKycRecord[] = [];
    for (const r of state.kycRecords) {
      const res = await inspectText(deps.env, r.analystView.notes);
      if (res.findings.length) {
        pushEvent(state, { source: 'security', category: 'info', kind: 'DLP_QUARANTINE', title: `Quarantined ${r.id} from BI dataset (${res.findings.map((f) => f.infoType).join(', ')})`, httpStatus: 200, outcomeCode: 'DLP_RETRO_QUARANTINE', traceparent, detail: { recordId: r.id, dlpMode: res.mode } });
      } else kept.push(r);
    }
    state.kycRecords = kept;
  }
  if (changed.includes('data.deidentifyPii=true')) {
    for (const r of state.kycRecords.filter((x) => !x.tokenized)) {
      const res = await deidentifyPii(deps.env, r.analystView);
      Object.assign(r.analystView, res.tokens);
      r.tokenized = true;
      r.dlpMode = res.mode;
    }
  }
  // Re-run detections when a rule is enabled (searches the retained window, like a Splunk ES correlation search).
  if (changed.some((c) => c.startsWith('sigma.') && c.endsWith('=true'))) runDetections(state, traceparent);
  recompute(state);
  return state;
}

export async function setKeyScope(state: SdsSessionState, keyScope: KeyScope, traceparent: string, deps: EngineDeps): Promise<SdsSessionState> {
  const generation = state.vault.generation + 1;
  state.vault = await provisionVault(deps.env, state.sessionId, keyScope, generation);
  state.missionAudit.m3.apacShredded410 = false;
  state.missionAudit.m3.siblingsStill200 = false;
  pushEvent(state, {
    source: 'security', category: 'info', kind: 'VAULT_REPROVISION', httpStatus: 200, outcomeCode: 'VAULT_REKEYED', traceparent,
    title: `Vault re-provisioned (generation ${generation}) · ${keyScope === 'per-tenant-kek' ? 'one KEK per tenant' : 'one shared platform KEK'}`,
    detail: { keyScope, generation, rootModes: state.vault.keks.map((k) => k.rootMode) }
  });
  recompute(state);
  return state;
}

export async function executeShred(state: SdsSessionState, erasureId: string, traceparent: string, deps: EngineDeps): Promise<{ httpStatus: number; outcomeCode: string; erasure?: ErasureRequest; state: SdsSessionState }> {
  const er = state.erasures.find((e) => e.id === erasureId);
  if (!er) return { httpStatus: 404, outcomeCode: 'ERASURE_NOT_FOUND', state };
  if (er.status === 'SHREDDED') return { httpStatus: 409, outcomeCode: 'ALREADY_SHREDDED', erasure: er, state };
  const { kekId, affected } = shredTenantKek(state.vault, er.tenantId);
  const signed = await deps.signer.sign('crypto-shred+jwt', { sub: er.tenantId, kekId, tenantsAffected: affected, erasureId: er.id, basis: 'GDPR Art.17' });
  er.status = 'SHREDDED';
  er.shreddedAt = new Date().toISOString();
  er.certificate = { jws: signed.jws, kid: signed.kid, signer: signed.signer, kekId, tenantsAffected: affected };
  const blast = affected.length > 1;
  pushEvent(state, {
    source: 'security', category: blast ? 'bad' : 'info', kind: 'CRYPTO_SHRED', httpStatus: 200, outcomeCode: blast ? 'SHRED_BLAST_RADIUS' : 'SHRED_SURGICAL', traceparent,
    title: blast ? `Shredded shared ${kekId}: ${affected.length} tenants lost their data` : `Shredded ${kekId} (only ${er.tenantId})`,
    detail: { kekId, affected, signer: signed.signer }
  });
  recompute(state);
  return { httpStatus: 200, outcomeCode: blast ? 'SHRED_BLAST_RADIUS' : 'SHRED_SURGICAL', erasure: er, state };
}

// ═════════════════════════ M1 · Samira (SASE) ═════════════════════════
export async function samiraAccess(state: SdsSessionState, device: DeviceId, traceparent: string, deps: EngineDeps) {
  const d = await accessPrivateApp(deps.env, state.policies.sase, state.sessionId, device);
  const entry = { id: rid('acc'), at: new Date().toISOString(), device, host: 'erp.fincore.internal', ...d };
  state.accessLog = [entry, ...state.accessLog].slice(0, MAX_LOG);
  const m1 = state.missionAudit.m1;
  if (device === 'byod' && d.httpStatus === 403) m1.byodDenied403 = true;
  if (device === 'managed-warp' && d.httpStatus === 200 && state.policies.sase.requireDevicePosture) m1.managedAllowed200 = true;
  const bad = device === 'byod' && d.httpStatus === 200;
  pushEvent(state, { source: 'samira', category: bad ? 'bad' : 'good', kind: 'ACCESS', title: `${device === 'byod' ? 'BYOD' : 'Managed WARP'} → erp.fincore.internal`, httpStatus: d.httpStatus, outcomeCode: d.outcomeCode, traceparent, detail: entry });
  recompute(state);
  return { httpStatus: d.httpStatus, outcomeCode: d.outcomeCode, entry, state };
}

export async function samiraDirectOrigin(state: SdsSessionState, traceparent: string, deps: EngineDeps) {
  const o = await privateOrigin(deps.env, state.sessionId, null);
  pushEvent(state, { source: 'samira', category: 'good', kind: 'ORIGIN_DIRECT', title: 'Direct hit on private origin (no tunnel)', httpStatus: o.status, outcomeCode: o.outcomeCode, traceparent, detail: { origin: 'erp.fincore.internal' } });
  return { httpStatus: o.status, outcomeCode: o.outcomeCode, state };
}

export function samiraDns(state: SdsSessionState, device: DeviceId, query: DnsQuery, traceparent: string) {
  const r = resolveDns(state.policies.sase, query);
  const entry = { id: rid('dns'), at: new Date().toISOString(), device, query, ...r };
  state.dnsLog = [entry, ...state.dnsLog].slice(0, MAX_LOG);
  const m1 = state.missionAudit.m1;
  if (query === 'shadow-llm-upload.example' && r.rcode === 'NXDOMAIN') m1.shadowAiSinkholed = true;
  if (query === 'api.github.com' && r.rcode === 'NOERROR' && state.policies.sase.sinkholeShadowAi) m1.githubResolved = true;
  const bad = query === 'shadow-llm-upload.example' && r.rcode === 'NOERROR';
  pushEvent(state, { source: 'samira', category: bad ? 'bad' : 'good', kind: 'DNS', title: `DNS ${query} → ${r.rcode} ${r.answer}`, httpStatus: 200, outcomeCode: r.rcode, traceparent, detail: entry });
  recompute(state);
  return { httpStatus: 200, outcomeCode: r.rcode, entry, state };
}

// ═════════════════════════ M2 · Mei-Ling (KYC) & Devon (BI/LLM) ═════════════════════════
export async function submitKyc(state: SdsSessionState, fixtureId: KycFixtureId, traceparent: string, deps: EngineDeps): Promise<KycSubmitResult & { state: SdsSessionState }> {
  const fx = KYC_FIXTURES[fixtureId];
  const rec = fx.record;
  const insp = await inspectText(deps.env, `${rec.notes}`);
  const m2 = state.missionAudit.m2;
  if (state.policies.data.inspectSecrets && insp.findings.length > 0) {
    m2.secretBlocked403 = true;
    pushEvent(state, { source: 'meiling', category: 'good', kind: 'DLP_INSPECT', title: `KYC blocked: ${insp.findings.map((f) => f.infoType).join(', ')}`, httpStatus: 403, outcomeCode: 'DLP_SECRET_DETECTED', traceparent, detail: { findings: insp.findings, dlpMode: insp.mode, fallbackReason: insp.fallbackReason } });
    recompute(state);
    return { httpStatus: 403, outcomeCode: 'DLP_SECRET_DETECTED', message: 'Blocked by Cloud DLP content.inspect: credentials detected in the submission.', findings: insp.findings, dlpMode: insp.mode, record: null, state };
  }
  let analystView: StoredKycRecord['analystView'] = { fullName: rec.fullName, email: rec.email, phone: rec.phone, nationalId: rec.nationalId, notes: rec.notes };
  let tokenized = false;
  let dlpMode = insp.mode;
  if (state.policies.data.deidentifyPii) {
    const de = await deidentifyPii(deps.env, rec);
    analystView = { ...de.tokens, notes: rec.notes };
    tokenized = true;
    dlpMode = de.mode;
  }
  const record: StoredKycRecord = { id: rid('kyc'), at: new Date().toISOString(), fixtureId, analystView, tokenized, dlpMode };
  state.kycRecords = [record, ...state.kycRecords].slice(0, MAX_LOG);
  if (fixtureId === 'kyc_clean' && tokenized) m2.cleanKycTokenized200 = true;
  const leaked = insp.findings.length > 0;
  const outcomeCode = leaked ? 'STORED_WITH_SECRET' : tokenized ? 'STORED_TOKENIZED' : 'STORED_RAW_PII';
  pushEvent(state, { source: 'meiling', category: leaked || !tokenized ? 'bad' : 'good', kind: 'KYC_SUBMIT', title: `KYC ${rec.fullName.split(' ')[0]} → ${outcomeCode}`, httpStatus: 200, outcomeCode, traceparent, detail: { recordId: record.id, dlpMode, findings: insp.findings } });
  recompute(state);
  return { httpStatus: 200, outcomeCode, message: leaked ? 'Stored. The AWS key is now in the BI dataset.' : tokenized ? 'Stored. PII tokenized before it reached BI.' : 'Stored with raw PII visible to BI / LLM.', findings: insp.findings, dlpMode, record, state };
}

export function devonReadDataset(state: SdsSessionState, traceparent: string) {
  const raw = analystViewHasRawPii(state.kycRecords);
  const m2 = state.missionAudit.m2;
  m2.analystZeroRawPii = state.kycRecords.length > 0 && !raw;
  pushEvent(state, { source: 'devon', category: raw ? 'bad' : 'good', kind: 'BI_READ', title: `BI / LLM dataset read · ${state.kycRecords.length} rows · ${raw ? 'raw PII exposed' : 'tokens only'}`, httpStatus: 200, outcomeCode: raw ? 'RAW_PII_EXPOSED' : 'TOKENS_ONLY', traceparent, detail: { rows: state.kycRecords.length } });
  recompute(state);
  return { httpStatus: 200, outcomeCode: raw ? 'RAW_PII_EXPOSED' : 'TOKENS_ONLY', rows: state.kycRecords.map((r) => ({ id: r.id, ...r.analystView })), state };
}

// ═════════════════════════ M3 · BYOK ═════════════════════════
export function meilingRequestErasure(state: SdsSessionState, tenantId: TenantId, traceparent: string) {
  const existing = state.erasures.find((e) => e.tenantId === tenantId && e.status === 'PENDING_DPO');
  if (existing) return { httpStatus: 200, outcomeCode: 'ERASURE_ALREADY_PENDING', erasure: existing, state };
  const er: ErasureRequest = { id: rid('gdpr'), at: new Date().toISOString(), tenantId, requestedBy: PERSONAS.meiling.email, status: 'PENDING_DPO' };
  state.erasures = [er, ...state.erasures].slice(0, MAX_LOG);
  pushEvent(state, { source: 'meiling', category: 'info', kind: 'GDPR_ERASURE_REQUEST', title: `GDPR Art.17 erasure filed for ${tenantId}`, httpStatus: 202, outcomeCode: 'PENDING_DPO', traceparent, detail: { erasureId: er.id, tenantId } });
  return { httpStatus: 202, outcomeCode: 'PENDING_DPO', erasure: er, state };
}

export async function devonReadTenants(state: SdsSessionState, traceparent: string, deps: EngineDeps) {
  const results: TenantReadResult[] = [];
  for (const t of TENANTS) results.push(await readTenant(deps.env, state.sessionId, state.vault, t));
  const m3 = state.missionAudit.m3;
  const apac = results.find((r) => r.tenantId === 'tenant-apac-01')!;
  const siblings = results.filter((r) => r.tenantId !== 'tenant-apac-01');
  const apacShredded = state.vault.tenants['tenant-apac-01'].status === 'DESTROYED';
  if (state.vault.keyScope === 'per-tenant-kek' && apacShredded) {
    if (apac.httpStatus === 410) m3.apacShredded410 = true;
    if (siblings.every((s) => s.httpStatus === 200)) m3.siblingsStill200 = true;
  }
  const collateral = siblings.some((s) => s.httpStatus === 410);
  for (const r of results) {
    pushEvent(state, { source: 'devon', category: r.httpStatus === 200 ? 'good' : r.tenantId === 'tenant-apac-01' ? 'info' : 'bad', kind: 'TENANT_READ', title: `Read ${r.tenantId} → ${r.httpStatus} ${r.outcomeCode}`, httpStatus: r.httpStatus, outcomeCode: r.outcomeCode, traceparent, detail: { tenantId: r.tenantId, collateral } });
  }
  recompute(state);
  return { httpStatus: 200, outcomeCode: collateral ? 'CROSS_TENANT_BLAST_RADIUS' : 'READ_COMPLETE', results, state };
}

// ═════════════════════════ M4 · Sigma + SOAR ═════════════════════════
function asLog(e: AuthEvent): LogEvent {
  return { ...e } as LogEvent;
}

/** Run enabled Sigma rules over the retained auth log; raise de-duplicated alerts. */
function runDetectionsInner(state: SdsSessionState, traceparent: string): SigmaAlert[] {
  const enabled = state.policies.detection.enabled;
  const logs = state.authLog.map(asLog);
  const raised: SigmaAlert[] = [];
  const has = (ruleId: SigmaRuleId, key: string) => state.alerts.some((a) => a.ruleId === ruleId && a.id.endsWith(`:${key}`));
  const raise = (ruleId: SigmaRuleId, key: string, a: Omit<SigmaAlert, 'id' | 'at' | 'ruleId' | 'status'>) => {
    if (has(ruleId, key)) return;
    const alert: SigmaAlert = { id: `${rid('ntb')}:${key}`, at: new Date().toISOString(), ruleId, status: 'NEW', ...a };
    state.alerts = [alert, ...state.alerts].slice(0, MAX_LOG);
    raised.push(alert);
    pushEvent(state, { source: 'security', category: 'bad', kind: 'SIGMA_ALERT', title: `Notable: ${a.title}`, httpStatus: 200, outcomeCode: ruleId, traceparent, detail: { alertId: alert.id, src_asn: a.src_asn, matched: a.matchedEventIds.length } });
  };

  if (enabled.CREDENTIAL_STUFFING) {
    for (const hit of evaluateCorrelation(logs, CORRELATIONS.CREDENTIAL_STUFFING, BASE_RULES)) {
      const ip = String(hit.group.src_ip);
      const sessions = state.authLog.filter((e) => e.src_ip === ip && e.action === 'login' && e.outcome === 'success').map((e) => e.session_ref);
      const first = hit.events[0] as unknown as AuthEvent;
      raise('CREDENTIAL_STUFFING', ip.replace(/\./g, '-'), { title: CORRELATIONS.CREDENTIAL_STUFFING.title, severity: 'high', user: first.user, src_asn: first.src_asn, session_refs: [...new Set(sessions)], matchedEventIds: hit.events.map((e) => String(e.id)) });
    }
  }
  if (enabled.IMPOSSIBLE_TRAVEL) {
    for (const hit of evaluateCorrelation(logs, CORRELATIONS.IMPOSSIBLE_TRAVEL, BASE_RULES)) {
      const evs = hit.events as unknown as AuthEvent[];
      // The anomalous leg is the login from a country other than the user's established (earliest) one.
      const home = evs[0].geo_country;
      const anomalous = evs.filter((e) => e.geo_country !== home);
      if (!anomalous.length) continue;
      raise('IMPOSSIBLE_TRAVEL', `${String(hit.group.user).split('@')[0]}-${anomalous[0].src_asn}`, { title: CORRELATIONS.IMPOSSIBLE_TRAVEL.title, severity: 'critical', user: String(hit.group.user), src_asn: anomalous[0].src_asn, session_refs: [...new Set(anomalous.map((e) => e.session_ref))], matchedEventIds: evs.map((e) => e.id) });
    }
  }
  if (enabled.CANARY_ACCESS) {
    const canary = BASE_RULES.find((r) => r.name === 'canary_access')!;
    for (const e of state.authLog.filter((x) => matchRule(asLog(x), canary))) {
      raise('CANARY_ACCESS', e.id, { title: canary.title, severity: 'critical', user: e.user, src_asn: e.src_asn, session_refs: [e.session_ref], matchedEventIds: [e.id] });
    }
  }
  if (raised.length) state.missionAudit.m4.sigmaAlertFired = true;
  return raised;
}

/** Module-level span for the service map. */
export function runDetections(state: SdsSessionState, traceparent: string): SigmaAlert[] {
  return withModuleSync('sigma', () => runDetectionsInner(state, traceparent));
}

function appendAuth(state: SdsSessionState, events: AuthEvent[]): void {
  state.authLog = [...state.authLog, ...events].slice(-MAX_AUTH);
}

function edgeVerdict(state: SdsSessionState, asn: string, sessionRef?: string): { httpStatus: number; outcomeCode: string } | null {
  if (state.containment.blockedAsns.includes(asn)) return { httpStatus: 403, outcomeCode: 'WAF_ASN_BLOCKED' };
  if (sessionRef && state.containment.revokedSessionRefs.includes(sessionRef)) return { httpStatus: 401, outcomeCode: 'CAEP_LOGOUT' };
  return null;
}

export function tylerAction(state: SdsSessionState, actionId: TylerActionId, traceparent: string) {
  const blocked = edgeVerdict(state, NET.tokyo.src_asn, TOKYO_SESSION);
  const httpStatus = blocked?.httpStatus ?? 200;
  const outcomeCode = blocked?.outcomeCode ?? 'OK';
  const ev = actionId === 'tokyo_login'
    ? authEvent({ user: TYLER, ...NET.tokyo, action: 'login', outcome: httpStatus === 200 ? 'success' : 'failure', session_ref: TOKYO_SESSION, httpStatus })
    : authEvent({ user: TYLER, ...NET.tokyo, action: 'api_call', outcome: httpStatus === 200 ? 'success' : 'failure', object: '/treasury/dashboard', session_ref: TOKYO_SESSION, httpStatus });
  appendAuth(state, [ev]);
  if (httpStatus === 200 && state.incidents.length > 0) state.missionAudit.m4.tokyoStill200 = true;
  pushEvent(state, { source: 'tyler', category: httpStatus === 200 ? 'good' : 'bad', kind: 'AUTH', title: `Tyler (Tokyo) ${actionId === 'tokyo_login' ? 'sign-in' : 'dashboard'} → ${httpStatus}`, httpStatus, outcomeCode, traceparent, detail: { session_ref: TOKYO_SESSION } });
  const alerts = runDetections(state, traceparent);
  recompute(state);
  return { httpStatus, outcomeCode, alerts, state };
}

export function actorAction(state: SdsSessionState, actionId: ActorActionId, traceparent: string) {
  const out: AuthEvent[] = [];
  let httpStatus = 200;
  let outcomeCode = 'OK';
  const base = Date.now();
  const latestActorSession = [...state.authLog].reverse().find((e) => e.action === 'login' && e.outcome === 'success' && e.session_ref.startsWith('sess-actor-'));

  if (actionId === 'credential_stuffing') {
    const verdict = edgeVerdict(state, NET.stuffing.src_asn);
    for (let i = 0; i < 25; i++) {
      const hit = i === 24 && !verdict;
      out.push(authEvent({ at: new Date(base - (25 - i) * 2_000).toISOString(), user: i === 24 ? TYLER : `user${String(i).padStart(3, '0')}@fincore.example`, ...NET.stuffing, action: 'login', outcome: hit ? 'success' : 'failure', session_ref: hit ? 'sess-actor-fra' : 'none', httpStatus: verdict?.httpStatus ?? (hit ? 200 : 401) }));
    }
    httpStatus = verdict?.httpStatus ?? 200;
    outcomeCode = verdict?.outcomeCode ?? 'ACCOUNT_TAKEOVER_SUCCESS';
  } else if (actionId === 'impossible_travel') {
    const verdict = edgeVerdict(state, NET.lagos.src_asn);
    httpStatus = verdict?.httpStatus ?? 200;
    outcomeCode = verdict?.outcomeCode ?? 'SESSION_ISSUED';
    out.push(authEvent({ user: TYLER, ...NET.lagos, action: 'login', outcome: verdict ? 'failure' : 'success', session_ref: verdict ? 'none' : 'sess-actor-lagos', httpStatus }));
  } else {
    if (!latestActorSession) {
      httpStatus = 401;
      outcomeCode = 'NO_SESSION';
    } else {
      const net = latestActorSession.session_ref === 'sess-actor-fra' ? NET.stuffing : NET.lagos;
      const verdict = edgeVerdict(state, net.src_asn, latestActorSession.session_ref);
      httpStatus = verdict?.httpStatus ?? 200;
      outcomeCode = verdict?.outcomeCode ?? (actionId === 'canary_read' ? 'FILE_SERVED' : 'PAYMENT_QUEUED');
      out.push(authEvent({ user: TYLER, ...net, action: actionId === 'canary_read' ? 'file_read' : 'api_call', outcome: httpStatus === 200 ? 'success' : 'failure', object: actionId === 'canary_read' ? '/finance/canary-payroll-2026.xlsx' : '/treasury/payments', session_ref: latestActorSession.session_ref, httpStatus }));
    }
  }
  appendAuth(state, out);
  pushEvent(state, { source: 'actor', category: httpStatus === 200 ? 'bad' : 'good', kind: 'AUTH', title: `External actor ${actionId.replace(/_/g, ' ')} → ${httpStatus}`, httpStatus, outcomeCode, traceparent, detail: { events: out.length } });
  const alerts = runDetections(state, traceparent);
  recompute(state);
  return { httpStatus, outcomeCode, alerts, state };
}

/** Analyst executes the Tines storyboard on a notable: CAEP logout of the anomalous session(s) + a WAF block on every ASN they came from. */
export async function runStory(state: SdsSessionState, alertId: string, traceparent: string, deps: EngineDeps) {
  const alert = state.alerts.find((a) => a.id === alertId);
  if (!alert) return { httpStatus: 404, outcomeCode: 'ALERT_NOT_FOUND', state };
  if (alert.status === 'CONTAINED') return { httpStatus: 409, outcomeCode: 'ALREADY_CONTAINED', incident: state.incidents.find((i) => i.id === alert.incidentId), state };

  const sessions = alert.session_refs.filter((s) => s !== TOKYO_SESSION && s !== 'none');
  // One alert can span several networks (e.g. impossible travel), so block each one, not only the alert's src_asn.
  const asns = [...new Set([alert.src_asn, ...state.authLog.filter((e) => sessions.includes(e.session_ref)).map((e) => e.src_asn)])].filter((a) => a !== NET.tokyo.src_asn);
  const actions: SoarIncident['actions'] = [
    ...sessions.map((s) => ({ name: 'CAEP_SESSION_REVOKE' as const, target: s, result: 'applied' as const })),
    ...asns.map((a) => ({ name: 'WAF_ASN_BLOCK' as const, target: a, result: 'applied' as const }))
  ];
  const incidentId = rid('inc');
  const dispatch = await dispatchTinesStory(deps.env, { incident_id: incidentId, alert_id: alert.id, rule: alert.ruleId, user: alert.user, actions: actions.map(({ name, target }) => ({ name, target })), session_ref: state.sessionId }, deps.fetchImpl);

  for (const a of actions) {
    if (a.name === 'CAEP_SESSION_REVOKE' && !state.containment.revokedSessionRefs.includes(a.target)) state.containment.revokedSessionRefs.push(a.target);
    if (a.name === 'WAF_ASN_BLOCK' && !state.containment.blockedAsns.includes(a.target)) state.containment.blockedAsns.push(a.target);
  }
  const incident: SoarIncident = { id: incidentId, at: new Date().toISOString(), alertId: alert.id, ruleId: alert.ruleId, actions, mode: dispatch.mode, storyRunGuid: dispatch.storyRunGuid, callbackVerified: dispatch.callbackVerified, fallbackReason: dispatch.fallbackReason };
  // Append-only: earlier incidents are never rewritten.
  state.incidents = [incident, ...state.incidents].slice(0, MAX_LOG);
  alert.status = 'CONTAINED';
  alert.incidentId = incidentId;
  state.missionAudit.m4.soarContained = true;
  pushEvent(state, { source: 'soar', category: 'good', kind: 'SOAR_CONTAINMENT', title: `Tines story: ${actions.map((a) => `${a.name}(${a.target})`).join(' + ')}`, httpStatus: 200, outcomeCode: dispatch.mode === 'tines-live' ? 'TINES_STORY_EXECUTED' : 'LOCAL_SOAR_FALLBACK', traceparent, detail: { incidentId, mode: dispatch.mode, storyRunGuid: dispatch.storyRunGuid, fallbackReason: dispatch.fallbackReason } });
  recompute(state);
  return { httpStatus: 200, outcomeCode: 'CONTAINED', incident, state };
}

export function recordTinesCallback(state: SdsSessionState, incidentId: string, storyRunGuid: string): boolean {
  const inc = state.incidents.find((i) => i.id === incidentId);
  if (!inc) return false;
  inc.callbackVerified = true;
  if (storyRunGuid) inc.storyRunGuid = storyRunGuid.slice(0, 80);
  return true;
}
