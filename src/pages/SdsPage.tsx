import React, { useCallback, useEffect, useState } from 'react';
import { Columns2, Monitor, RotateCcw, Shield } from 'lucide-react';
import { RoleSwitcherBar, XRayTelemetryDrawer, useVerifiedUser, type ObservabilitySpan, type RoleSeatItem } from '@c2pig/lab-shell';
import {
  API_PREFIX,
  EMPTY_AUDIT,
  TENANTS,
  cloneDefaultPolicies,
  type ActorActionId,
  type DeviceId,
  type DnsQuery,
  type KeyScope,
  type KycFixtureId,
  type SdsSessionState,
  type TenantId,
  type TenantKeyState,
  type TenantReadResult,
  type TylerActionId
} from '../contracts/sdsContract.ts';
import { ControlPlane, type ControlPlaneTab, type PolicyPatch, type SigmaRuleView } from '../components/sds/ControlPlane.tsx';
import { ForensicDrawer, type ForensicItem } from '../components/sds/ForensicDrawer.tsx';
import { MissionBar } from '../components/sds/MissionBar.tsx';
import { OpsPane, type LastResult } from '../components/sds/OpsPane.tsx';

type ViewMode = 'split' | 'ops' | 'control-plane';
type MobileSeat = 'ops' | 'sec';
type ApiResult = { httpStatus?: number; outcomeCode?: string; message?: string; state?: SdsSessionState } & Record<string, unknown>;
const EMPTY_TRACE = '00-00000000000000000000000000000000-0000000000000000-01';

function freshSessionId(): string {
  return `sess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

function emptyState(sessionId: string): SdsSessionState {
  const tenants = Object.fromEntries(TENANTS.map((t) => [t, { tenantId: t, kekId: 'pending', status: 'ENABLED' }])) as Record<TenantId, TenantKeyState>;
  return {
    sessionId, policies: cloneDefaultPolicies(), accessLog: [], dnsLog: [], kycRecords: [],
    vault: { keyScope: 'shared-platform-kek', generation: 0, keks: [], tenants, records: [] },
    erasures: [], authLog: [], alerts: [], incidents: [], containment: { revokedSessionRefs: [], blockedAsns: [] },
    events: [], missionAudit: JSON.parse(JSON.stringify(EMPTY_AUDIT)), updatedAt: new Date().toISOString()
  };
}

export const SdsPage: React.FC = () => {
  const [sessionId] = useState(freshSessionId);
  const [state, setState] = useState<SdsSessionState>(() => emptyState(sessionId));
  const [viewMode, setViewMode] = useState<ViewMode>('split');
  const [mobileSeat, setMobileSeat] = useState<MobileSeat>('ops');
  const [tab, setTab] = useState<ControlPlaneTab>('cf1');
  const [last, setLast] = useState<LastResult | null>(null);
  const [biRows, setBiRows] = useState<Array<Record<string, string>> | null>(null);
  const [tenantReads, setTenantReads] = useState<TenantReadResult[] | null>(null);
  const [rules, setRules] = useState<SigmaRuleView[]>([]);
  const [inspected, setInspected] = useState<ForensicItem | null>(null);
  const [spans, setSpans] = useState<ObservabilitySpan[]>([]);
  const [busy, setBusy] = useState(false);
  const verifiedUser = useVerifiedUser();

  const span = useCallback(
    (method: string, path: string, status: number, ms: number, traceparent: string, summary: Record<string, unknown>) => {
      const parts = traceparent.split('-');
      setSpans((prev) => [
        {
          id: `sp_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
          traceparent, trace_id: parts[1] || '0'.repeat(32), span_id: parts[2] || '0'.repeat(16), parent_span_id: '0'.repeat(16),
          session_id: sessionId, method, path, status, latency_ms: ms, timestamp: new Date().toISOString(),
          otlp_export: 'configured', redacted_auth_header: null, redaction_applied: false, execution_origin: 'cloudflare-edge', response_summary: summary
        } as ObservabilitySpan,
        ...prev
      ].slice(0, 40));
    },
    [sessionId]
  );

  const call = useCallback(
    async (path: string, body: Record<string, unknown>): Promise<{ status: number; data: ApiResult | null }> => {
      const t0 = performance.now();
      const res = await fetch(`${API_PREFIX}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Id': sessionId },
        body: JSON.stringify({ session_id: sessionId, ...body })
      });
      const data = (await res.json().catch(() => null)) as ApiResult | null;
      span('POST', `${API_PREFIX}${path}`, res.status, Math.max(1, Math.round(performance.now() - t0)), res.headers.get('traceparent') || EMPTY_TRACE, { path, outcome: data?.outcomeCode });
      if (data?.state) setState(data.state);
      return { status: res.status, data };
    },
    [sessionId, span]
  );

  useEffect(() => {
    void fetch(`${API_PREFIX}/state?session=${encodeURIComponent(sessionId)}`, { headers: { 'X-Session-Id': sessionId }, cache: 'no-store' })
      .then((r) => (r.ok ? (r.json() as Promise<SdsSessionState>) : null))
      .then((s) => s && setState(s))
      .catch(() => undefined);
    void fetch(`${API_PREFIX}/sigma/rules`, { cache: 'no-store' })
      .then((r) => (r.ok ? (r.json() as Promise<SigmaRuleView[]>) : []))
      .then(setRules)
      .catch(() => undefined);
  }, [sessionId]);

  const guarded = (fn: () => Promise<void>) => async () => {
    setBusy(true);
    try { await fn(); } finally { setBusy(false); }
  };
  const op = (label: string, path: string, body: Record<string, unknown>, after?: (d: ApiResult) => void) =>
    guarded(async () => {
      const { status, data } = await call(path, body);
      if (data) {
        setLast({ label, httpStatus: data.httpStatus ?? status, outcomeCode: data.outcomeCode ?? (status < 400 ? 'OK' : 'ERROR'), message: data.message });
        after?.(data);
      }
    })();
  const sec = (path: string, body: Record<string, unknown>) => guarded(async () => { await call(path, body); })();

  const onReset = guarded(async () => {
    const { data } = await call('/reset', {});
    if (data && (data as unknown as SdsSessionState).policies) {
      setState(data as unknown as SdsSessionState);
      setLast(null); setBiRows(null); setTenantReads(null); setInspected(null);
    }
  });

  const alerts = state.alerts.filter((a) => a.status === 'NEW').length + state.erasures.filter((e) => e.status === 'PENDING_DPO').length;
  const seats: RoleSeatItem<MobileSeat>[] = [
    { id: 'ops', name: 'Samira / Mei-Ling / Devon / Tyler', roleLabel: 'Op/Eng · Task Screen', appLabel: 'WARP Laptop + KYC/BI + Treasury' },
    { id: 'sec', name: verifiedUser.name || 'Security team', roleLabel: 'Sec Role Control Plane', appLabel: 'Cloudflare One + DLP/KMS + Splunk/Tines', isAssignedSecurityRole: true,
      badge: alerts > 0 ? { text: `${alerts} Pending`, tone: 'crimson', pulse: true } : null }
  ];
  const showOps = viewMode !== 'control-plane';
  const showSec = viewMode !== 'ops';

  return (
    <div className="sds-shell">
      <header className="sds-topbar">
        <div className="sds-topbar-left">
          <Shield size={20} style={{ color: 'var(--accent-primary)' }} />
          <span style={{ fontSize: 'var(--text-lg)', fontWeight: 'var(--weight-bold)' }}>0trust.dev · SASE, Data Security &amp; SecOps SOAR</span>
        </div>
        <div className="sds-topbar-right">
          <div className="sds-segmented sds-desktop-toggle" role="group" aria-label="Workspace layout mode">
            {([['split', Columns2, 'Split View'], ['ops', Monitor, 'Task Screen Only'], ['control-plane', Shield, 'Control Plane Only']] as const).map(([id, Icon, label]) => (
              <button key={id} type="button" className={`sds-segmented-btn ${viewMode === id ? 'is-active' : ''}`} onClick={() => setViewMode(id)}>
                <Icon size={14} /><span>{label}</span>
              </button>
            ))}
          </div>
          <button type="button" className="btn btn-secondary" disabled={busy} onClick={onReset}><RotateCcw size={14} /><span>Reset Session</span></button>
        </div>
      </header>

      <MissionBar audit={state.missionAudit} />

      <div className="sds-mobile-switcher">
        <RoleSwitcherBar seats={seats} activeSeatId={mobileSeat} onSelectSeat={setMobileSeat} currentUserName={verifiedUser.name} ariaLabel="Switch between the Task Screen and the Security Control Plane" />
      </div>

      <main className="sds-workspace">
        <div className={viewMode === 'split' ? 'sds-split-grid' : 'sds-single-grid'}>
          {showOps && (
            <div className={mobileSeat === 'ops' ? '' : 'hidden-mobile'}>
              <OpsPane
                onClearLast={() => setLast(null)}
                state={state} busy={busy} last={last} biRows={biRows} tenantReads={tenantReads}
                onAccess={(device: DeviceId) => op(`Samira → erp.fincore.internal (${device})`, '/sase/access', { device })}
                onDirectOrigin={() => op('Samira → origin URL (no tunnel)', '/sase/origin-direct', {})}
                onDns={(device: DeviceId, query: DnsQuery) => op(`DNS ${query}`, '/sase/dns', { device, query })}
                onKyc={(fixtureId: KycFixtureId) => op('Mei-Ling → KYC submit', '/dlp/kyc', { fixtureId })}
                onReadDataset={() => op('Devon → BI / LLM dataset', '/bi/dataset', {}, (d) => setBiRows((d.rows as Array<Record<string, string>>) ?? []))}
                onErasure={(tenantId: TenantId) => op(`Mei-Ling → erasure request ${tenantId}`, '/vault/erasure', { tenantId })}
                onReadTenants={() => op('Devon → cross-tenant ledger query', '/vault/read', {}, (d) => setTenantReads((d.results as TenantReadResult[]) ?? null))}
                onTyler={(actionId: TylerActionId) => op(`Tyler → ${actionId}`, '/auth/tyler', { actionId })}
                onActor={(actionId: ActorActionId) => op(`External actor → ${actionId}`, '/auth/actor', { actionId })}
              />
            </div>
          )}
          {showSec && (
            <div className={mobileSeat === 'sec' ? '' : 'hidden-mobile'}>
              <ControlPlane
                state={state} secName={verifiedUser.name} tab={tab} onTab={setTab} busy={busy} rules={rules}
                onPolicy={(patch: PolicyPatch) => sec('/policy', { policies: patch })}
                onKeyScope={(keyScope: KeyScope) => sec('/vault/scope', { keyScope })}
                onShred={(erasureId: string) => sec('/vault/shred', { erasureId })}
                onRunStory={(alertId: string) => sec('/soar/run', { alertId })}
                onInspect={setInspected}
              />
            </div>
          )}
        </div>
      </main>

      <ForensicDrawer item={inspected} onClose={() => setInspected(null)} />
      <XRayTelemetryDrawer spans={spans} onClear={() => setSpans([])} />
    </div>
  );
};
