import React from 'react';
import { Database, Globe, Laptop, UserX } from 'lucide-react';
import { StatusBadge } from '@c2pig/lab-shell';
import {
  ACTOR_ACTIONS,
  DEVICES,
  DNS_QUERIES,
  KYC_FIXTURES,
  PERSONAS,
  TENANT_LABELS,
  TENANTS,
  TYLER_ACTIONS,
  type ActorActionId,
  type DeviceId,
  type DnsQuery,
  type KycFixtureId,
  type SdsSessionState,
  type TenantId,
  type TenantReadResult,
  type TylerActionId
} from '../../contracts/sdsContract.ts';

export type OpsGroup = 'sase' | 'data' | 'auth';
export interface LastResult {
  label: string;
  httpStatus: number;
  outcomeCode: string;
  message?: string;
}

export interface OpsPaneProps {
  state: SdsSessionState;
  busy: boolean;
  last: LastResult | null;
  biRows: Array<Record<string, string>> | null;
  tenantReads: TenantReadResult[] | null;
  onAccess: (device: DeviceId) => void;
  onDirectOrigin: () => void;
  onDns: (device: DeviceId, query: DnsQuery) => void;
  onKyc: (fixtureId: KycFixtureId) => void;
  onReadDataset: () => void;
  onErasure: (tenantId: TenantId) => void;
  onReadTenants: () => void;
  onTyler: (id: TylerActionId) => void;
  onActor: (id: ActorActionId) => void;
  /** Clears the result banner when the persona or device changes, so a previous persona's result is never shown over the next one. */
  onClearLast?: () => void;
  group: OpsGroup;
  onGroup: (g: OpsGroup) => void;
  device: DeviceId;
  onDevice: (d: DeviceId) => void;
}

const GROUPS: Array<{ id: OpsGroup; label: string }> = [
  { id: 'sase', label: 'Samira · Remote laptop' },
  { id: 'data', label: 'Mei-Ling / Devon · KYC & BI' },
  { id: 'auth', label: 'Tyler / External Actor' }
];

const tone = (s: number) => (s >= 400 ? 'blocked' : 'allowed');
/** A control stopped the action even when the transport status is 200 (for example a sinkholed DNS answer). */
const isBlocked = (r: { httpStatus: number; outcomeCode: string }) => r.httpStatus >= 400 || /NXDOMAIN|BLOCK|DENIED|SINKHOLE|SHRED/i.test(r.outcomeCode);

/** LEFT PANE (Op/Eng Task Screen): ordinary work plus the external actor's attempts. No security controls here. */
export const OpsPane: React.FC<OpsPaneProps> = (p) => {
  const { group, device } = p;
  const setGroup = p.onGroup;
  const setDevice = p.onDevice;
  const d = DEVICES[device];

  return (
    <section className="wb-pane" aria-label="Op/Eng Task Screen">
      <header className="wb-pane-header wb-pane-header--ops">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          {group === 'sase' ? <Laptop size={18} style={{ color: 'var(--surface-header-ops-accent)', flexShrink: 0 }} /> : group === 'data' ? <Database size={18} style={{ color: 'var(--surface-header-ops-accent)', flexShrink: 0 }} /> : <Globe size={18} style={{ color: 'var(--surface-header-ops-accent)', flexShrink: 0 }} />}
          <div>
            <div className="wb-pane-title">Op/Eng Task Screen</div>
            <div className="wb-pane-subtitle">
              {group === 'sase' && `${PERSONAS.samira.name} · ${PERSONAS.samira.role}`}
              {group === 'data' && `${PERSONAS.meiling.name} (KYC) · ${PERSONAS.devon.name} (BI / LLM)`}
              {group === 'auth' && `${PERSONAS.tyler.name} (Tokyo) vs ${PERSONAS.actor.name}`}
            </div>
          </div>
        </div>
        <div className="ds-segmented sds-persona-tabs" role="group" aria-label="Task Screen Persona Group" style={{ flexShrink: 0 }}>
          {GROUPS.map((g) => (
            <button key={g.id} type="button" data-focus={`group:${g.id}`} aria-pressed={group === g.id} className={`ds-segmented-btn ${group === g.id ? 'is-active' : ''}`} onClick={() => { setGroup(g.id); p.onClearLast?.(); }}>{g.label}</button>
          ))}
        </div>
      </header>

      <div className="wb-pane-body">
        {/* Fixed-height slot: the banner appears and disappears without moving the buttons below it. */}
        <div style={{ minHeight: 76 }}>
          {p.last ? (
            <div className={`sds-card ${isBlocked(p.last) ? 'is-bad' : 'is-good'}`} role="status">
              <div className="sds-row">
                <StatusBadge tone={isBlocked(p.last) ? 'blocked' : 'allowed'} mono>{isBlocked(p.last) ? 'Blocked' : 'Allowed'} · HTTP {p.last.httpStatus} · {p.last.outcomeCode}</StatusBadge>
                <span className="sds-muted">{p.last.label}</span>
              </div>
              {p.last.message && <div className="sds-muted">{p.last.message}</div>}
            </div>
          ) : (
            <div className="sds-muted" role="status">Results of your actions appear here.</div>
          )}
        </div>

        {group === 'sase' && (
          <div className="sds-list">
            <div className="sds-card">
              <div className="sds-title">Which laptop is Samira using?</div>
              <div className="sds-row">
                {(Object.keys(DEVICES) as DeviceId[]).map((id) => (
                  <button key={id} type="button" data-focus={`device:${id}`} className={`sds-chip-btn ${device === id ? 'is-active' : ''}`} onClick={() => { setDevice(id); p.onClearLast?.(); }}>{DEVICES[id].label}</button>
                ))}
              </div>
              <div className="sds-muted sds-mono">
                WARP {d.warpConnected ? 'connected' : 'off'} · disk {d.diskEncrypted ? 'encrypted' : 'unencrypted'} · {d.osVersion} · {d.managed ? 'MDM managed' : 'unmanaged'}
              </div>
            </div>
            <div className="sds-card">
              <div className="sds-title">Open the private ERP</div>
              <div className="sds-muted">erp.fincore.internal has no public ingress. It is only reachable through the SASE tunnel.</div>
              <div className="sds-row">
                <button type="button" className="btn btn-primary" data-focus="op:access" disabled={p.busy} onClick={() => p.onAccess(device)}>Open erp.fincore.internal</button>
                <button type="button" className="btn btn-secondary" disabled={p.busy} onClick={p.onDirectOrigin}>Try the origin URL directly</button>
              </div>
            </div>
            <div className="sds-card">
              <div className="sds-title">Browse (Gateway DNS)</div>
              {DNS_QUERIES.map((q) => (
                <div key={q} className="sds-row">
                  <span className="sds-mono">{q}</span>
                  <button type="button" className="btn btn-secondary" data-focus={`op:dns:${q}`} disabled={p.busy} onClick={() => p.onDns(device, q)}>
                    {q === 'api.github.com' ? 'Push code to GitHub' : 'Upload Q4 forecast to "free AI summarizer"'}
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        {group === 'data' && (
          <div className="sds-list">
            <div className="sds-card">
              <div className="sds-title">{PERSONAS.meiling.name} · KYC onboarding portal</div>
              {(Object.keys(KYC_FIXTURES) as KycFixtureId[]).map((id) => {
                const f = KYC_FIXTURES[id];
                return (
                  <div key={id} className={`sds-card ${f.category === 'bad' ? 'is-bad' : 'is-good'}`}>
                    <div className="sds-row">
                      <span className="sds-title">{f.label}</span>
                      <button type="button" className="btn btn-primary" data-focus={`op:kyc:${id}`} disabled={p.busy} onClick={() => p.onKyc(id)}>Submit</button>
                    </div>
                    <div className="sds-muted sds-mono">{f.record.fullName} · {f.record.email} · {f.record.nationalId}</div>
                    <div className="sds-muted sds-mono">notes: {f.record.notes}</div>
                  </div>
                );
              })}
            </div>
            <div className="sds-card">
              <div className="sds-row">
                <span className="sds-title">{PERSONAS.devon.name} · BI / LLM customer dataset</span>
                <button type="button" className="btn btn-secondary" data-focus="op:dataset" disabled={p.busy} onClick={p.onReadDataset}>Load dataset</button>
              </div>
              {p.biRows && p.biRows.length === 0 && <div className="sds-muted">Dataset is empty.</div>}
              {p.biRows && p.biRows.length > 0 && (
                <table className="sds-table">
                  <thead><tr><th>name</th><th>email</th><th>national id</th><th>notes</th></tr></thead>
                  <tbody>
                    {p.biRows.map((r) => (
                      <tr key={r.id}><td className="sds-mono">{r.fullName.slice(0, 22)}</td><td className="sds-mono">{r.email.slice(0, 22)}</td><td className="sds-mono">{r.nationalId.slice(0, 22)}</td><td className="sds-mono">{r.notes.slice(0, 40)}</td></tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
            <div className="sds-card">
              <div className="sds-title">{PERSONAS.meiling.name} · GDPR Art.17 erasure</div>
              <div className="sds-muted">A tenant offboards and asks for all of its data to be erased. The DPO executes it in the vault.</div>
              <div className="sds-row">
                {TENANTS.map((t) => (
                  <button key={t} type="button" className="btn btn-secondary" data-focus={`op:erasure:${t}`} disabled={p.busy} onClick={() => p.onErasure(t)}>Request erasure · {t}</button>
                ))}
              </div>
            </div>
            <div className="sds-card">
              <div className="sds-row">
                <span className="sds-title">{PERSONAS.devon.name} · Cross-tenant ledger query</span>
                <button type="button" className="btn btn-secondary" data-focus="op:read-tenants" disabled={p.busy} onClick={p.onReadTenants}>Run query</button>
              </div>
              {p.tenantReads?.map((r) => (
                <div key={r.tenantId} className="sds-row">
                  <span className="sds-mono">{r.tenantId} <span className="sds-muted">({TENANT_LABELS[r.tenantId]})</span></span>
                  <StatusBadge tone={tone(r.httpStatus)} size="sm" mono>{r.httpStatus} {r.outcomeCode}</StatusBadge>
                </div>
              ))}
            </div>
          </div>
        )}

        {group === 'auth' && (
          <div className="sds-list">
            <div className="sds-card is-good">
              <div className="sds-title">{PERSONAS.tyler.name} · Treasury Ops, Tokyo office</div>
              {TYLER_ACTIONS.map((a) => (
                <div key={a.id} className="sds-row">
                  <span><span className="sds-title">{a.label}</span><div className="sds-muted">{a.detail}</div></span>
                  <button type="button" className="btn btn-primary" data-focus={`op:tyler:${a.id}`} disabled={p.busy} onClick={() => p.onTyler(a.id)}>Go</button>
                </div>
              ))}
            </div>
            <div className="sds-card is-bad">
              <div className="sds-title"><UserX size={14} /> {PERSONAS.actor.name}</div>
              {ACTOR_ACTIONS.map((a) => (
                <div key={a.id} className="sds-row">
                  <span><span className="sds-title">{a.label}</span><div className="sds-muted">{a.detail}</div></span>
                  <button type="button" className="btn btn-secondary" data-focus={`op:actor:${a.id}`} disabled={p.busy} onClick={() => p.onActor(a.id)}>Attempt</button>
                </div>
              ))}
            </div>
            <div className="sds-card">
              <div className="sds-title">Recent sign-in activity</div>
              <table className="sds-table">
                <tbody>
                  {[...p.state.authLog].reverse().slice(0, 8).map((e) => (
                    <tr key={e.id}>
                      <td className="sds-mono">{new Date(e.at).toLocaleTimeString()}</td>
                      <td>{e.user.split('@')[0]}</td>
                      <td className="sds-mono">{e.geo_city} · {e.src_asn}</td>
                      <td>{e.action}{e.object ? ` ${e.object}` : ''}</td>
                      <td><StatusBadge tone={tone(e.httpStatus)} size="sm" mono>{e.httpStatus}</StatusBadge></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
