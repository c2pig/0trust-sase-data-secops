import React from 'react';
import { CheckCircle2, Circle } from 'lucide-react';
import { StatusBadge } from '@c2pig/lab-shell';
import type { MissionAudit } from '../../contracts/sdsContract.ts';

export const MissionBar: React.FC<{ audit: MissionAudit }> = ({ audit }) => {
  const { m1, m2, m3, m4 } = audit;
  const cards = [
    { id: 'M1', title: 'SASE Posture & DNS Sinkhole', passed: m1.passed, rows: [
      { label: 'BYOD 403 + shadow-llm NXDOMAIN', where: 'Samira tab: turn on the device posture and DNS controls on the right; try the personal laptop and the shadow AI domain', ok: m1.byodDenied403 && m1.shadowAiSinkholed },
      { label: 'WARP laptop 200 + api.github.com NOERROR', where: 'Samira tab: use the managed MacBook and resolve api.github.com', ok: m1.managedAllowed200 && m1.githubResolved }
    ] },
    { id: 'M2', title: 'Cloud DLP Masking', passed: m2.passed, rows: [
      { label: 'Raw AWS key blocked (403)', where: 'Mei-Ling / Devon tab: turn on DLP inspection; submit the KYC with the pasted AWS key', ok: m2.secretBlocked403 },
      { label: 'Clean KYC → tok_* (200), zero raw PII in BI', where: 'Mei-Ling / Devon tab: submit Normal KYC onboarding, then Devon reads the BI dataset', ok: m2.cleanKycTokenized200 && m2.analystZeroRawPii }
    ] },
    { id: 'M3', title: 'Per-Tenant Crypto-Shred', passed: m3.passed, rows: [
      { label: 'tenant-apac-01 → 410 CRYPTO_SHREDDED', where: 'Mei-Ling requests the erasure; then the DPO runs Execute crypto-shred in the right pane; read the tenants', ok: m3.apacShredded410 && m3.perTenantIsolation },
      { label: 'EMEA + AMER still 200 OK', where: 'Read the tenants again after the shred', ok: m3.siblingsStill200 }
    ] },
    { id: 'M4', title: 'Sigma → Tines Containment', passed: m4.passed, rows: [
      { label: 'Sigma alert → CAEP logout + WAF ASN block', where: 'Tyler / External Actor tab: Sign in as Tyler from Lagos; watch the Splunk tab on the right', ok: m4.sigmaAlertFired && m4.soarContained },
      { label: 'Tokyo session still 200 OK', where: 'Tyler tab: Sign in from Tokyo office, then Open treasury dashboard', ok: m4.tokyoStill200 }
    ] }
  ];
  return (
    <section className="sds-mission-bar" aria-label="Security Missions">
      {cards.map((c) => (
        <div key={c.id} className={`sds-mission-card ${c.passed ? 'is-passed' : ''}`}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
            <span style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)' }}>{c.id} · {c.title}</span>
            <StatusBadge tone={c.passed ? 'allowed' : 'neutral'} size="sm">{c.passed ? 'Verified' : 'Unverified'}</StatusBadge>
          </div>
          <div className="sds-mission-assertions">
            {c.rows.map((r) => (
              <div key={r.label} className="sds-assertion-row">
                {r.ok ? <CheckCircle2 size={13} style={{ color: 'var(--accent-emerald)', flexShrink: 0 }} /> : <Circle size={13} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />}
                <span>{r.label}{r.where && <span style={{ display: 'block', color: 'var(--text-muted)', fontSize: '0.85em' }}>{r.where}</span>}</span>
              </div>
            ))}
          </div>
        </div>
      ))}
    </section>
  );
};
