import React, { useCallback, useEffect, useState } from 'react';
import { Columns2, Monitor, RotateCcw, Shield } from 'lucide-react';
import {
  RoleSwitcherBar,
  SegmentedControl,
  WorkbenchHeader,
  XRayTelemetryDrawer,
  useVerifiedUser,
  type ObservabilitySpan,
  type RoleSeatItem
} from '@c2pig/lab-shell';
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
import { OpsPane, type LastResult, type OpsGroup } from '../components/sds/OpsPane.tsx';
import { GuidedMode } from '../guided/shell/GuidedMode.tsx';
import { GuidedLocatedBanner, GuidedMissionCards, GuidedModeSwitch } from '../guided/shell/GuidedChrome.tsx';
import { useGuidedFlow } from '../guided/shell/useGuidedFlow.ts';
import { requestFailedResult } from '../guided/shell/guidedTypes.ts';
import { startSdsTour } from '../guided/sdsTour.ts';
import { SDS_MISSIONS, type SdsStep } from '../guided/sdsMissions.ts';

type ViewMode = 'split' | 'ops' | 'control-plane';
type MobileSeat = 'ops' | 'sec';
type ApiResult = { httpStatus?: number; outcomeCode?: string; message?: string; state?: SdsSessionState } & Record<string, unknown>;
const EMPTY_TRACE = '00-00000000000000000000000000000000-0000000000000000-01';

function freshSessionId(): string {
  return `sess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

/** One plain sentence for the access and DNS verdicts, which carry detail in `entry` rather than `message`. */
function entryText(entry: Record<string, unknown> | undefined): string {
  if (!entry) return '';
  const failures = entry.postureFailures as string[] | undefined;
  if (failures?.length) return `Device posture failed: ${failures.map((f) => f.toLowerCase().replace(/_/g, ' ')).join(', ')}.`;
  if (typeof entry.answer === 'string' && typeof entry.query === 'string') return `${entry.query} resolved to ${entry.answer} (${String(entry.category ?? 'no category')}).`;
  if (typeof entry.host === 'string') return `Access to ${entry.host} granted through the tunnel.`;
  return '';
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
  const [group, setGroup] = useState<OpsGroup>('sase');
  const [device, setDevice] = useState<DeviceId>('managed-warp');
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

  const resetSession = async (): Promise<boolean> => {
    setBusy(true);
    try {
      const { status, data } = await call('/reset', {});
      if (data && (data as unknown as SdsSessionState).policies) {
        setState(data as unknown as SdsSessionState);
        setLast(null); setBiRows(null); setTenantReads(null); setInspected(null);
      }
      return status < 400;
    } finally {
      setBusy(false);
    }
  };
  const onReset = () => void resetSession();

  const guided = useGuidedFlow<SdsStep>({
    storagePrefix: 'sase-data-secops',
    missions: SDS_MISSIONS,
    state,
    reset: resetSession,
    navigate: (step) => {
      setViewMode('split');
      if (step.locate.pane === 'ops') {
        setGroup(step.locate.group);
        if (step.locate.device) setDevice(step.locate.device);
        setMobileSeat('ops');
      } else {
        setTab(step.locate.tab);
        setMobileSeat('sec');
      }
      setLast(null);
    },
    openTour: startSdsTour
  });

  const runGuidedStep = (step: SdsStep) => guided.guard(step, () => runGuidedStepRaw(step));

  const runGuidedStepRaw = async (step: SdsStep) => {
    const run = step.run;
    setBusy(true);
    try {
      let path = '';
      let body: Record<string, unknown> = {};
      switch (run.type) {
        case 'policy': await call('/policy', { policies: run.patch }); break;
        case 'keyScope': await call('/vault/scope', { keyScope: run.keyScope }); break;
        case 'access': path = '/sase/access'; body = { device: run.device }; break;
        case 'dns': path = '/sase/dns'; body = { device: run.device, query: run.query }; break;
        case 'kyc': path = '/dlp/kyc'; body = { fixtureId: run.fixtureId }; break;
        case 'dataset': path = '/bi/dataset'; break;
        case 'erasure': path = '/vault/erasure'; body = { tenantId: run.tenantId }; break;
        case 'readTenants': path = '/vault/read'; break;
        case 'tyler': path = '/auth/tyler'; body = { actionId: run.actionId }; break;
        case 'actor': path = '/auth/actor'; body = { actionId: run.actionId }; break;
        case 'shred': {
          const er = state.erasures.find((e) => e.tenantId === run.tenantId && e.status === 'PENDING_DPO');
          if (er) { path = '/vault/shred'; body = { erasureId: er.id }; }
          break;
        }
        case 'story': {
          const alert = state.alerts.find((a) => a.ruleId === run.ruleId && a.status === 'NEW');
          if (alert) { path = '/soar/run'; body = { alertId: alert.id }; }
          break;
        }
      }
      if (!path) {
        guided.record(step, { code: step.resultCode || 'APPLIED', tone: 'ok', text: step.resultNote || '' });
        return;
      }
      const { status, data } = await call(path, body);
      // A body without an outcome code is a gateway or login error, not a decision of the lab.
      if (!data || (status >= 400 && !data.outcomeCode)) {
        guided.record(step, requestFailedResult(data ? new Error(`HTTP ${status}`) : undefined));
        return;
      }
      if (run.type === 'dataset') setBiRows((data.rows as Array<Record<string, string>>) ?? []);
      if (run.type === 'readTenants') setTenantReads((data.results as TenantReadResult[]) ?? null);
      const httpStatus = data.httpStatus ?? status;
      const results = run.type === 'readTenants' ? ((data.results as TenantReadResult[]) ?? []) : [];
      const text = results.length
        ? results.map((r) => `${r.tenantId}: ${r.httpStatus} ${r.outcomeCode}`).join('. ')
        : data.message || entryText(data.entry as Record<string, unknown> | undefined) || (data.outcomeCode === 'TOKENS_ONLY' ? 'The analyst dataset holds tokens only.' : data.outcomeCode === 'RAW_PII_EXPOSED' ? 'The analyst dataset still exposes raw PII.' : '');
      const blocked = httpStatus >= 400 || /NXDOMAIN|BLOCK|DENIED|SINKHOLE|SHRED|CAEP_LOGOUT/i.test(String(data.outcomeCode ?? ''));
      guided.record(step, { code: `${httpStatus} ${data.outcomeCode ?? ''}`.trim(), tone: blocked ? 'block' : 'ok', text });
    } finally {
      setBusy(false);
    }
  };

  const alerts = state.alerts.filter((a) => a.status === 'NEW').length + state.erasures.filter((e) => e.status === 'PENDING_DPO').length;
  const seats: RoleSeatItem<MobileSeat>[] = [
    { id: 'ops', name: 'Samira / Mei-Ling / Devon / Tyler', roleLabel: 'Op/Eng · Task Screen', appLabel: 'WARP Laptop + KYC/BI + Treasury' },
    { id: 'sec', name: verifiedUser.name || 'Security team', roleLabel: 'Sec Role Control Plane', appLabel: 'Cloudflare One + DLP/KMS + Splunk/Tines', isAssignedSecurityRole: true,
      badge: alerts > 0 ? { text: `${alerts} Pending`, tone: 'crimson', pulse: true } : null }
  ];
  const showOps = viewMode !== 'control-plane';
  const showSec = viewMode !== 'ops';

  return (
    <div className="wb-shell">
      <WorkbenchHeader
        title="Security Operations · Protect data and respond fast"
        icon={<Shield size={18} style={{ color: 'var(--accent-primary)', flexShrink: 0 }} />}
        backHref="/"
        backLabel="All Labs"
        actions={
          <>
            <GuidedModeSwitch
              mode={guided.mode}
              onChange={guided.setMode}
              onTour={() => startSdsTour(guided.mode)}
            />
            {guided.mode === 'self-drive' && (
              <>
                <SegmentedControl<ViewMode>
                  className="wb-desktop-only"
                  ariaLabel="Workspace layout mode"
                  value={viewMode}
                  onChange={setViewMode}
                  options={[
                    { id: 'split', label: 'Split View', icon: <Columns2 size={14} /> },
                    { id: 'ops', label: 'Task Screen', icon: <Monitor size={14} /> },
                    { id: 'control-plane', label: 'Control Plane', icon: <Shield size={14} /> }
                  ]}
                />
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={busy}
                  onClick={onReset}
                >
                  <RotateCcw size={13} />
                  <span>Reset Session</span>
                </button>
              </>
            )}
          </>
        }
      />

      {guided.mode === 'guided' ? (
        <GuidedMode
          finish={{
            title: 'You protected data and contained an attack',
            text: 'You limited access to managed devices, masked PII, shredded one tenant\u2019s key without touching the others and contained a stolen account automatically.'
          }}
          missions={SDS_MISSIONS}
          missionIndex={guided.missionIndex}
          completed={guided.completed}
          busy={busy}
          lastResult={guided.lastResult}
          stepResults={guided.stepResults}
          onRunStep={runGuidedStep}
          onLocate={guided.locate}
          onNextMission={guided.nextMission}
          onRestartMission={guided.restartMission}
          onOpenSelfDrive={() => guided.setMode('self-drive')}
          onReplay={guided.replay}
        />
      ) : (
        <>
          <GuidedMissionCards missions={SDS_MISSIONS} earned={guided.earned} onLocateStep={guided.locate} />
          {guided.located && <GuidedLocatedBanner from={guided.located.from} onBack={() => guided.setMode('guided')} />}

          <div className="wb-container wb-mobile-switcher">
            <RoleSwitcherBar
              seats={seats}
              activeSeatId={mobileSeat}
              onSelectSeat={setMobileSeat}
              currentUserName={verifiedUser.name}
              ariaLabel="Switch between the Task Screen and the Security Control Plane"
            />
          </div>

          <main className="wb-container wb-workspace">
            <div className={viewMode === 'split' ? 'wb-split-grid' : 'wb-single-grid'}>
              {showOps && (
                <div className={mobileSeat === 'ops' ? '' : 'wb-hidden-mobile'}>
                  <OpsPane
                    group={group} onGroup={setGroup} device={device} onDevice={setDevice}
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
                <div className={mobileSeat === 'sec' ? '' : 'wb-hidden-mobile'}>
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
        </>
      )}

      <ForensicDrawer item={inspected} onClose={() => setInspected(null)} />
      <XRayTelemetryDrawer spans={spans} onClear={() => setSpans([])} />
    </div>
  );
};
