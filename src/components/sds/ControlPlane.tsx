import React from 'react';
import { KeyRound, Radar, Shield, Workflow } from 'lucide-react';
import { StatusBadge, SurfaceCard } from '@c2pig/lab-shell';
import {
  SEC_PERSONAS,
  TENANTS,
  TENANT_LABELS,
  type KeyScope,
  type SdsSessionState,
  type SigmaRuleId
} from '../../contracts/sdsContract.ts';
import type { ForensicItem } from './ForensicDrawer.tsx';
import type { PolicyPatch } from '../../guided/sdsMissions.ts';

export type ControlPlaneTab = 'cf1' | 'vault' | 'soc' | 'activity';
export interface SigmaRuleView {
  id: SigmaRuleId;
  title: string;
  level: string;
  yaml: string;
}
export type { PolicyPatch };
export interface ControlPlaneProps {
  state: SdsSessionState;
  secName: string | null;
  tab: ControlPlaneTab;
  onTab: (t: ControlPlaneTab) => void;
  busy: boolean;
  rules: SigmaRuleView[];
  onPolicy: (patch: PolicyPatch) => void;
  onKeyScope: (scope: KeyScope) => void;
  onShred: (erasureId: string) => void;
  onRunStory: (alertId: string) => void;
  onInspect: (item: ForensicItem) => void;
}

const TABS: Array<[ControlPlaneTab, string]> = [
  ['cf1', 'Cloudflare One'],
  ['vault', 'Cloud DLP & KMS Vault'],
  ['soc', 'Splunk ES & Tines'],
  ['activity', 'Activity']
];
const tone = (s: number) => (s >= 400 ? 'blocked' : 'allowed');
const time = (iso: string) => new Date(iso).toLocaleTimeString();

const Toggle: React.FC<{ checked: boolean; disabled: boolean; onChange: (v: boolean) => void; title: string; code: string; detail: string; focus: string }> = ({ checked, disabled, onChange, title, code, detail, focus }) => (
  <label className="sds-policy-row" data-focus={focus}>
    <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
    <span>
      <span className="sds-title">{title}</span> <span className="sds-mono">{code}</span>
      <div className="sds-muted">{detail}</div>
    </span>
  </label>
);

/**
 * RIGHT PANE (Sec Role Control Plane): Cloudflare One + Cloud DLP/KMS Vault + Splunk ES & Tines SOAR.
 * STRICT ROLE SEPARATION: configuration and response only. No attack / inject buttons and no auto-tours;
 * every signal here is produced by the Task Screen on the left.
 */
export const ControlPlane: React.FC<ControlPlaneProps> = ({ state, secName, tab, onTab, busy, rules, onPolicy, onKeyScope, onShred, onRunStory, onInspect }) => {
  const persona = tab === 'vault' ? SEC_PERSONAS.dpo : tab === 'soc' ? SEC_PERSONAS.soc : SEC_PERSONAS.netsec;
  const p = state.policies;
  return (
    <section className="wb-pane" aria-label="Sec Role Control Plane">
      <header className="wb-pane-header wb-pane-header--sec">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Shield size={18} style={{ color: 'var(--surface-header-sec-accent)', flexShrink: 0 }} />
          <div>
            <div className="wb-pane-title">{secName ?? persona.name} · {persona.role} (You)</div>
            <div className="wb-pane-subtitle">{persona.product}</div>
          </div>
        </div>
      </header>

      <div className="wb-tabs" role="tablist">
        {TABS.map(([id, label]) => (
          <button key={id} type="button" role="tab" aria-selected={tab === id} className={`wb-tab ${tab === id ? 'is-active' : ''}`} onClick={() => onTab(id)}>{label}</button>
        ))}
      </div>

      <div className="wb-pane-body">
        {tab === 'cf1' && (
          <div className="sds-list">
            <div className="sds-card">
              <div className="sds-title">Access · application erp.fincore.internal</div>
              <Toggle focus="policy:requireDevicePosture" checked={p.sase.requireDevicePosture} disabled={busy} onChange={(v) => onPolicy({ sase: { requireDevicePosture: v } })} title="Require device posture" code="warp && disk_encryption && os >= min && managed" detail="Unmanaged devices are denied before a tunnel token is minted, so the private origin is never reached." />
            </div>
            <SurfaceCard title="Gateway · DNS policies">
              <Toggle focus="policy:sinkholeShadowAi" checked={p.sase.sinkholeShadowAi} disabled={busy} onChange={(v) => onPolicy({ sase: { sinkholeShadowAi: v } })} title="Block category: Unapproved AI / Data Upload" code="dns.content_category in {AI_UPLOAD} → block (0.0.0.0)" detail="Shadow-AI upload domains resolve to the sinkhole. Approved developer tools keep resolving." />
            </SurfaceCard>
            <div className="sds-card">
              <div className="sds-title">Access logs</div>
              {state.accessLog.length === 0 && <div className="sds-muted">No access requests yet.</div>}
              {state.accessLog.map((a) => (
                <button key={a.id} type="button" className="sds-telemetry-row" onClick={() => onInspect({ title: `Access · ${a.host}`, httpStatus: a.httpStatus, outcomeCode: a.outcomeCode, subtitle: a.device, sections: [{ title: 'Access decision', value: a }] })}>
                  <StatusBadge tone={tone(a.httpStatus)} size="sm" mono>{a.httpStatus}</StatusBadge>
                  <span style={{ flex: 1 }}>{a.device} → {a.host} <span className="sds-muted sds-mono">{a.outcomeCode}{a.postureFailures.length ? ` · ${a.postureFailures.join(', ')}` : ''}</span></span>
                  <span className="sds-muted sds-mono">{time(a.at)}</span>
                </button>
              ))}
            </div>
            <div className="sds-card">
              <div className="sds-title">Gateway DNS logs</div>
              {state.dnsLog.length === 0 && <div className="sds-muted">No DNS queries yet.</div>}
              {state.dnsLog.map((d) => (
                <button key={d.id} type="button" className="sds-telemetry-row" onClick={() => onInspect({ title: `DNS · ${d.query}`, httpStatus: 200, outcomeCode: d.rcode, subtitle: d.category, sections: [{ title: 'Gateway DNS log', value: d }] })}>
                  <StatusBadge tone={d.rcode === 'NXDOMAIN' ? 'blocked' : 'allowed'} size="sm" mono>{d.rcode}</StatusBadge>
                  <span style={{ flex: 1 }}>{d.query} <span className="sds-muted sds-mono">→ {d.answer} · {d.category}</span></span>
                  <span className="sds-muted sds-mono">{time(d.at)}</span>
                </button>
              ))}
            </div>
          </div>
        )}

        {tab === 'vault' && (
          <div className="sds-list">
            <div className="sds-card">
              <div className="sds-title">Sensitive Data Protection (Cloud DLP)</div>
              <Toggle focus="policy:inspectSecrets" checked={p.data.inspectSecrets} disabled={busy} onChange={(v) => onPolicy({ data: { inspectSecrets: v } })} title="Inspect intake for credentials" code="content.inspect · AWS_CREDENTIALS + AWS_ACCESS_KEY_ID" detail="Blocks submissions that carry secrets (403) and quarantines existing BI rows that match." />
              <Toggle focus="policy:deidentifyPii" checked={p.data.deidentifyPii} disabled={busy} onChange={(v) => onPolicy({ data: { deidentifyPii: v } })} title="Tokenize PII before BI / LLM" code="content.deidentify · CRYPTO_DETERMINISTIC (KMS-wrapped) → tok_*" detail="Deterministic tokens keep joins working for analytics without exposing raw values. Existing rows are re-tokenized." />
            </div>
            <SurfaceCard
              title={`BYOK key hierarchy · generation ${state.vault.generation}`}
              actions={
                <StatusBadge tone={state.vault.keyScope === 'per-tenant-kek' ? 'allowed' : 'warn'} size="sm">
                  {state.vault.keyScope}
                </StatusBadge>
              }
            >
              <div className="sds-muted">Cloud KMS root key → {state.vault.keyScope === 'per-tenant-kek' ? 'one AES-KW KEK per tenant' : 'one shared platform KEK'} → per-record AES-GCM-256 DEKs</div>
              <div className="sds-row" style={{ margin: '8px 0' }}>
                <button type="button" className="btn btn-secondary btn-sm" data-focus="op:rekey-per-tenant" disabled={busy} onClick={() => onKeyScope('per-tenant-kek')}>Re-key: one KEK per tenant</button>
                <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={() => onKeyScope('shared-platform-kek')}>Re-key: shared platform KEK</button>
              </div>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Tenant</th>
                    <th>KEK ID</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {TENANTS.map((t) => {
                    const ks = state.vault.tenants[t];
                    const kek = state.vault.keks.find((k) => k.kekId === ks.kekId);
                    return (
                      <tr key={t}>
                        <td className="mono">{t}<div className="sds-muted">{TENANT_LABELS[t]}</div></td>
                        <td className="mono">{ks.kekId}<div className="sds-muted">{kek?.rootMode}</div></td>
                        <td><StatusBadge tone={ks.status === 'ENABLED' ? 'allowed' : 'blocked'} size="sm" mono dot>{ks.status}</StatusBadge></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </SurfaceCard>
            <div className="sds-card">
              <div className="sds-title">Erasure requests (DPO queue)</div>
              {state.erasures.length === 0 && <div className="sds-muted">No erasure requests.</div>}
              {state.erasures.map((e) => (
                <div key={e.id} className={`sds-card ${e.status === 'SHREDDED' ? 'is-good' : ''}`}>
                  <div className="sds-row">
                    <span className="sds-mono">{e.tenantId} · {time(e.at)}</span>
                    {e.status === 'PENDING_DPO' ? (
                      <button type="button" className="btn btn-primary" data-focus={`op:shred:${e.tenantId}`} disabled={busy} onClick={() => onShred(e.id)}>Execute crypto-shred</button>
                    ) : (
                      <button type="button" className="sds-chip-btn" onClick={() => onInspect({ title: `Crypto-shred certificate · ${e.tenantId}`, httpStatus: 200, outcomeCode: e.certificate!.tenantsAffected.length > 1 ? 'SHRED_BLAST_RADIUS' : 'SHRED_SURGICAL', subtitle: `${e.certificate!.signer} · ${e.certificate!.kid}`, sections: [{ title: 'Certificate', value: e.certificate }, { title: 'Signed JWS (ES256)', value: e.certificate!.jws }] })}>
                        Shredded · {e.certificate?.tenantsAffected.length} tenant(s) · certificate
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
            <div className="sds-card">
              <div className="sds-title">BI dataset (analyst view)</div>
              {state.kycRecords.length === 0 && <div className="sds-muted">No KYC rows yet.</div>}
              {state.kycRecords.map((r) => (
                <button key={r.id} type="button" className="sds-telemetry-row" onClick={() => onInspect({ title: `BI row ${r.id}`, httpStatus: 200, outcomeCode: r.tokenized ? 'TOKENIZED' : 'RAW', subtitle: r.dlpMode, sections: [{ title: 'Analyst view', value: r.analystView }] })}>
                  <StatusBadge tone={r.tokenized ? 'allowed' : 'warn'} size="sm" mono>{r.tokenized ? 'tok_*' : 'RAW'}</StatusBadge>
                  <span style={{ flex: 1 }} className="sds-mono">{r.analystView.email.slice(0, 28)}</span>
                  <span className="sds-muted sds-mono">{r.dlpMode}</span>
                </button>
              ))}
            </div>
          </div>
        )}

        {tab === 'soc' && (
          <div className="sds-list">
            <div className="sds-card">
              <div className="sds-title"><Radar size={14} /> Correlation searches (Sigma)</div>
              {rules.map((r) => (
                <div key={r.id}>
                  <Toggle focus={`policy:${r.id}`} checked={p.detection.enabled[r.id]} disabled={busy} onChange={(v) => onPolicy({ detection: { enabled: { [r.id]: v } } })} title={r.title} code={`${r.id} · ${r.level}`} detail="" />
                  <details><summary className="sds-muted">Sigma rule</summary><pre className="sds-diff">{r.yaml}</pre></details>
                </div>
              ))}
            </div>
            <div className="sds-card">
              <div className="sds-title">Incident Review · notables</div>
              {state.alerts.length === 0 && <div className="sds-muted">No notables. Enabled searches run on every sign-in event.</div>}
              {state.alerts.map((a) => (
                <div key={a.id} className={`sds-card ${a.status === 'CONTAINED' ? 'is-good' : 'is-bad'}`}>
                  <div className="sds-row">
                    <button type="button" className="sds-chip-btn" onClick={() => onInspect({ title: `Notable · ${a.ruleId}`, httpStatus: 200, outcomeCode: a.status, subtitle: a.title, sections: [{ title: 'Notable', value: a }, { title: 'Matched events', value: state.authLog.filter((e) => a.matchedEventIds.includes(e.id)) }] })}>{a.ruleId} · {a.severity}</button>
                    <StatusBadge tone={a.status === 'CONTAINED' ? 'allowed' : 'blocked'} size="sm">{a.status}</StatusBadge>
                  </div>
                  <div className="sds-muted sds-mono">{a.user} · {a.src_asn} · sessions {a.session_refs.join(', ') || 'n/a'}</div>
                  {a.status === 'NEW' && (
                    <button type="button" className="btn btn-primary" data-focus="op:story" disabled={busy} onClick={() => onRunStory(a.id)}>
                      <Workflow size={12} /> Run Tines story: CAEP logout + WAF ASN block
                    </button>
                  )}
                </div>
              ))}
            </div>
            <div className="sds-card">
              <div className="sds-title">Tines storyboard</div>
              <div className="sds-muted sds-mono">Webhook (HMAC-SHA256) → Enrich ASN → CAEP session revoke → WAF ASN block → Signed response · 4 s timeout, local fallback</div>
              {state.incidents.length === 0 && <div className="sds-muted">No story runs yet.</div>}
              {state.incidents.map((i) => (
                <button key={i.id} type="button" className="sds-telemetry-row" onClick={() => onInspect({ title: `Story run · ${i.id}`, httpStatus: 200, outcomeCode: i.mode === 'tines-live' ? 'TINES_STORY_EXECUTED' : 'LOCAL_SOAR_FALLBACK', subtitle: i.fallbackReason ?? i.storyRunGuid, sections: [{ title: 'Incident', value: i }] })}>
                  <StatusBadge tone={i.mode === 'tines-live' ? 'allowed' : 'info'} size="sm">{i.mode}</StatusBadge>
                  <span style={{ flex: 1 }} className="sds-mono">{i.actions.map((a) => `${a.name}(${a.target})`).join(' + ')}</span>
                  <span className="sds-muted sds-mono">{time(i.at)}</span>
                </button>
              ))}
              <div className="sds-muted sds-mono">Enforced at edge: revoked {state.containment.revokedSessionRefs.join(', ') || 'none'} · blocked {state.containment.blockedAsns.join(', ') || 'none'}</div>
            </div>
          </div>
        )}

        {tab === 'activity' && (
          <div className="sds-list">
            {state.events.length === 0 && <div className="sds-muted">No activity yet.</div>}
            {state.events.map((e) => (
              <button key={e.id} type="button" className="sds-telemetry-row" onClick={() => onInspect({ title: e.title, httpStatus: e.httpStatus, outcomeCode: e.outcomeCode, subtitle: `${e.source} · ${e.traceparent}`, sections: [{ title: 'Event detail', value: e.detail }] })}>
                <StatusBadge tone={e.httpStatus >= 400 ? 'blocked' : e.category === 'bad' ? 'warn' : 'allowed'} size="sm" mono>{e.httpStatus}</StatusBadge>
                <span style={{ flex: 1 }}>
                  <span className="sds-title">{e.title}</span>
                  <div className="sds-muted sds-mono">{e.source} · {e.outcomeCode}</div>
                </span>
              </button>
            ))}
          </div>
        )}
      </div>
    </section>
  );
};
