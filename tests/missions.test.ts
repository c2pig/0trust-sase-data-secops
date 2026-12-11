import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { onRequest as pagesOnRequest } from '../functions/api/sase-data-secops/[[route]].ts';
import { createCloudRunApp } from '../server/app.ts';
import { buildKvKey, SESSION_TTL_SECONDS } from '../server/engine/sdsEngine.ts';
import type { SdsSessionState, SigmaAlert } from '../src/contracts/sdsContract.ts';

const P = '/api/sase-data-secops';
type Caller = (method: 'GET' | 'POST', path: string, body?: Record<string, unknown>) => Promise<Response>;
type R = { httpStatus: number; outcomeCode: string; state: SdsSessionState } & Record<string, any>;

const ENV = { ENVIRONMENT: 'development', LAB_SLUG: 'sase-data-secops', KMS_SANDBOX_FALLBACK: 'true', DLP_SANDBOX_FALLBACK: 'true' };

function cloudRunCaller(sid: string, kv = new MemoryKvAdapter({ labSlug: 'sase-data-secops' })): Caller {
  const app = createCloudRunApp({ env: ENV, kv });
  return (method, path, body) =>
    Promise.resolve(app.request(`http://localhost:6187${P}${path}`, { method, headers: { 'Content-Type': 'application/json', 'X-Session-Id': sid }, body: body ? JSON.stringify({ session_id: sid, ...body }) : undefined }));
}

function pagesCaller(sid: string): Caller {
  const kv = new MemoryKvAdapter({ labSlug: 'sase-data-secops' });
  return (method, path, body) =>
    pagesOnRequest({
      request: new Request(`https://lab.0trust.dev${P}${path}`, { method, headers: { 'Content-Type': 'application/json', 'X-Session-Id': sid }, body: body ? JSON.stringify({ session_id: sid, ...body }) : undefined }),
      env: { ENVIRONMENT: 'development', LAB_SLUG: 'sase-data-secops', STATE_KV: kv }
    });
}

async function runAllMissions(call: Caller) {
  const post = async (path: string, body: Record<string, unknown>, status: number) => {
    const res = await call('POST', path, body);
    assert.equal(res.status, status, `${path} ${JSON.stringify(body)} should be ${status}`);
    return (await res.json()) as R;
  };
  const policy = (policies: Record<string, unknown>) => post('/policy', { policies }, 200);

  const init = (await (await call('GET', '/state?session=e2e')).json()) as SdsSessionState;
  assert.equal(init.policies.sase.requireDevicePosture, false);
  assert.equal(init.vault.keyScope, 'shared-platform-kek');

  // ═══ M1 · Broken by default: BYOD reaches ERP, shadow-AI resolves
  assert.equal((await post('/sase/access', { device: 'byod' }, 200)).outcomeCode, 'ACCESS_GRANTED_NO_POSTURE_CHECK');
  assert.equal((await post('/sase/dns', { device: 'byod', query: 'shadow-llm-upload.example' }, 200)).outcomeCode, 'NOERROR');
  assert.equal((await post('/sase/origin-direct', {}, 401)).outcomeCode, 'ORIGIN_IAM_LOCKED');
  await policy({ sase: { requireDevicePosture: true, sinkholeShadowAi: true } });
  const byod = await post('/sase/access', { device: 'byod' }, 403);
  assert.equal(byod.outcomeCode, 'ACCESS_DENIED');
  assert.ok(byod.entry.postureFailures.includes('WARP_NOT_CONNECTED'));
  const sink = await post('/sase/dns', { device: 'managed-warp', query: 'shadow-llm-upload.example' }, 200);
  assert.equal(sink.entry.answer, '0.0.0.0');
  assert.equal(sink.outcomeCode, 'NXDOMAIN');
  assert.equal((await post('/sase/access', { device: 'managed-warp' }, 200)).outcomeCode, 'ACCESS_GRANTED');
  const gh = await post('/sase/dns', { device: 'managed-warp', query: 'api.github.com' }, 200);
  assert.equal(gh.outcomeCode, 'NOERROR');
  assert.equal(gh.state.missionAudit.m1.passed, true);
  assert.equal(gh.state.missionAudit.m2.passed, false);

  // ═══ M2 · Broken: AWS key and raw PII reach BI
  assert.equal((await post('/dlp/kyc', { fixtureId: 'kyc_aws_key' }, 200)).outcomeCode, 'STORED_WITH_SECRET');
  assert.equal((await post('/dlp/kyc', { fixtureId: 'kyc_clean' }, 200)).outcomeCode, 'STORED_RAW_PII');
  assert.equal((await post('/bi/dataset', {}, 200)).outcomeCode, 'RAW_PII_EXPOSED');
  await policy({ data: { inspectSecrets: true, deidentifyPii: true } });
  const blocked = await post('/dlp/kyc', { fixtureId: 'kyc_aws_key' }, 403);
  assert.equal(blocked.outcomeCode, 'DLP_SECRET_DETECTED');
  assert.ok(blocked.findings.some((f: { infoType: string }) => f.infoType === 'AWS_ACCESS_KEY_ID'));
  assert.ok(!JSON.stringify(blocked.findings).includes('AKIA4Q7ZJ3XLMN2PQRST'), 'quotes are masked');
  const clean = await post('/dlp/kyc', { fixtureId: 'kyc_clean' }, 200);
  assert.match(clean.record.analystView.email, /^tok_[A-Za-z0-9_-]+$/);
  const again = await post('/dlp/kyc', { fixtureId: 'kyc_clean' }, 200);
  assert.equal(again.record.analystView.email, clean.record.analystView.email, 'deterministic tokens');
  const ds = await post('/bi/dataset', {}, 200);
  assert.equal(ds.outcomeCode, 'TOKENS_ONLY');
  assert.ok(!JSON.stringify(ds.rows).includes('Aiko'));
  assert.ok(!JSON.stringify(ds.rows).includes('AKIA'));
  assert.equal(ds.state.missionAudit.m2.passed, true);

  // ═══ M3 · Broken: one shared KEK -> shredding APAC takes EMEA/AMER down too
  const er1 = await post('/vault/erasure', { tenantId: 'tenant-apac-01' }, 202);
  const shred1 = await post('/vault/shred', { erasureId: er1.erasure.id }, 200);
  assert.equal(shred1.outcomeCode, 'SHRED_BLAST_RADIUS');
  const read1 = await post('/vault/read', {}, 200);
  assert.equal(read1.outcomeCode, 'CROSS_TENANT_BLAST_RADIUS');
  assert.ok(read1.results.every((r: { httpStatus: number }) => r.httpStatus === 410));
  await post('/vault/scope', { keyScope: 'per-tenant-kek' }, 200);
  const pre = await post('/vault/read', {}, 200);
  assert.ok(pre.results.every((r: { httpStatus: number }) => r.httpStatus === 200));
  assert.match(pre.results[0].plaintextPreview, /Lim Wei Ling/);
  const er2 = await post('/vault/erasure', { tenantId: 'tenant-apac-01' }, 202);
  const shred2 = await post('/vault/shred', { erasureId: er2.erasure.id }, 200);
  assert.equal(shred2.outcomeCode, 'SHRED_SURGICAL');
  assert.equal(shred2.erasure.certificate.jws.split('.').length, 3);
  assert.deepEqual(shred2.erasure.certificate.tenantsAffected, ['tenant-apac-01']);
  assert.equal((await post('/vault/shred', { erasureId: er2.erasure.id }, 409)).outcomeCode, 'ALREADY_SHREDDED');
  const read2 = await post('/vault/read', {}, 200);
  const by = Object.fromEntries(read2.results.map((r: { tenantId: string; httpStatus: number; outcomeCode: string }) => [r.tenantId, r]));
  assert.equal(by['tenant-apac-01'].httpStatus, 410);
  assert.equal(by['tenant-apac-01'].outcomeCode, 'CRYPTO_SHREDDED_KEY_REVOKED');
  assert.equal(by['tenant-emea-99'].httpStatus, 200);
  assert.equal(by['tenant-amer-42'].httpStatus, 200);
  assert.equal(read2.state.missionAudit.m3.passed, true);

  // ═══ M4 · Broken: detections off -> takeover succeeds silently
  const it0 = await post('/auth/actor', { actionId: 'impossible_travel' }, 200);
  assert.equal(it0.alerts.length, 0);
  assert.equal((await post('/auth/actor', { actionId: 'attacker_api_call' }, 200)).outcomeCode, 'PAYMENT_QUEUED');
  // Enabling the correlation search finds the impossible travel in the retained window.
  const en = await policy({ detection: { enabled: { IMPOSSIBLE_TRAVEL: true, CREDENTIAL_STUFFING: true, CANARY_ACCESS: true } } });
  const itAlert = en.state.alerts.find((a: SigmaAlert) => a.ruleId === 'IMPOSSIBLE_TRAVEL')!;
  assert.ok(itAlert);
  assert.equal(itAlert.src_asn, 'AS37148');
  assert.deepEqual(itAlert.session_refs, ['sess-actor-lagos']);
  const stuff = await post('/auth/actor', { actionId: 'credential_stuffing' }, 200);
  const csAlert = stuff.alerts.find((a: SigmaAlert) => a.ruleId === 'CREDENTIAL_STUFFING');
  assert.ok(csAlert, 'credential stuffing correlation fires');
  assert.equal(csAlert.src_asn, 'AS203020');

  const run = await post('/soar/run', { alertId: itAlert.id }, 200);
  assert.equal(run.incident.mode, 'local-soar-fallback');
  assert.equal(run.incident.fallbackReason, 'TINES_WEBHOOK_URL_UNSET');
  assert.deepEqual(run.incident.actions.map((a: { name: string; target: string }) => `${a.name}:${a.target}`), ['CAEP_SESSION_REVOKE:sess-actor-lagos', 'WAF_ASN_BLOCK:AS37148']);
  const run2 = await post('/soar/run', { alertId: csAlert.id }, 200);
  assert.equal(run2.state.incidents.length, 2, 'second incident appended');
  assert.equal(run2.state.incidents[1].id, run.incident.id, 'prior incident untouched');
  assert.equal((await post('/soar/run', { alertId: itAlert.id }, 409)).outcomeCode, 'ALREADY_CONTAINED');

  assert.equal((await post('/auth/actor', { actionId: 'impossible_travel' }, 403)).outcomeCode, 'WAF_ASN_BLOCKED');
  assert.equal((await post('/auth/actor', { actionId: 'credential_stuffing' }, 403)).outcomeCode, 'WAF_ASN_BLOCKED');
  const tokyo = await post('/auth/tyler', { actionId: 'tokyo_dashboard' }, 200);
  assert.equal(tokyo.state.missionAudit.m4.passed, true);
  const st = tokyo.state;
  assert.ok(st.missionAudit.m1.passed && st.missionAudit.m2.passed && st.missionAudit.m3.passed && st.missionAudit.m4.passed);
  return st;
}

describe('Workbench 4 · M1–M4 Dual-Assertion E2E', () => {
  it('Cloud Run origin (Hono) passes all four missions with offline doubles', async () => {
    await runAllMissions(cloudRunCaller('sess_e2e_cloudrun'));
  });

  it('Pages Functions fallback passes all four missions', async () => {
    await runAllMissions(pagesCaller('sess_e2e_pages'));
  });

  it('containing an alert that spans two networks blocks both', async () => {
    const call = cloudRunCaller('sess_two_asns');
    const post = async (path: string, body: Record<string, unknown>) => (await (await call('POST', path, body)).json()) as R;
    await post('/policy', { policies: { detection: { enabled: { IMPOSSIBLE_TRAVEL: true, CREDENTIAL_STUFFING: true, CANARY_ACCESS: true } } } });
    await post('/auth/actor', { actionId: 'impossible_travel' });
    const { state } = await post('/auth/actor', { actionId: 'credential_stuffing' });
    const alert = state.alerts.find((a: SigmaAlert) => a.ruleId === 'IMPOSSIBLE_TRAVEL' && a.session_refs.length === 2)!;
    assert.ok(alert, 'one impossible travel alert covers both attacker sessions');

    const { incident } = await post('/soar/run', { alertId: alert.id });
    const blocked = incident.actions.filter((a: { name: string }) => a.name === 'WAF_ASN_BLOCK').map((a: { target: string }) => a.target);
    assert.deepEqual(blocked.sort(), ['AS203020', 'AS37148']);
    for (const actionId of ['impossible_travel', 'credential_stuffing']) {
      assert.equal((await post('/auth/actor', { actionId })).outcomeCode, 'WAF_ASN_BLOCKED', actionId);
    }
    assert.equal((await call('POST', '/auth/tyler', { actionId: 'tokyo_dashboard' })).status, 200);
  });

  it('persists state under lab:sase-data-secops:<sid> with a 1h TTL', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'sase-data-secops' });
    const puts: Array<{ key: string; ttl?: number }> = [];
    const orig = kv.put.bind(kv);
    kv.put = async (key: string, value: string, opts?: { expirationTtl?: number }) => {
      puts.push({ key, ttl: opts?.expirationTtl });
      return orig(key, value, opts);
    };
    const call = cloudRunCaller('sess_ttl', kv);
    await call('POST', '/sase/access', { device: 'managed-warp' });
    assert.equal(buildKvKey('sess_ttl'), 'lab:sase-data-secops:sess_ttl');
    assert.ok(puts.some((p) => p.key === 'lab:sase-data-secops:sess_ttl' && p.ttl === SESSION_TTL_SECONDS && SESSION_TTL_SECONDS === 3600));
  });

  it('GET /status reports signer, DLP and SOAR modes without URLs or secrets', async () => {
    const res = await cloudRunCaller('sess_status')('GET', '/status');
    assert.equal(res.status, 200);
    const body = (await res.json()) as Record<string, unknown>;
    assert.equal(body.lab, 'sase-data-secops');
    assert.equal(body.dlp, 'deterministic-sandbox');
    assert.equal(body.soar, 'local-soar-fallback');
    assert.equal(body.allReal, false);
    assert.doesNotMatch(JSON.stringify(body), /https?:|hmac|BEGIN/i);
  });

  it('rejects unknown inputs and unsigned SOAR callbacks', async () => {
    const call = cloudRunCaller('sess_bad');
    assert.equal((await call('POST', '/sase/access', { device: 'tablet' })).status, 400);
    assert.equal((await call('POST', '/sase/dns', { device: 'byod', query: 'evil.example' })).status, 400);
    assert.equal((await call('POST', '/vault/erasure', { tenantId: 'tenant-x' })).status, 400);
    assert.equal((await call('POST', '/soar/callback', { incident_id: 'x' })).status, 401);
    assert.equal((await call('POST', '/soar/run', { alertId: 'nope' })).status, 404);
  });

  it('serves the Sigma rule catalog as YAML', async () => {
    const rules = (await (await cloudRunCaller('sess_rules')('GET', '/sigma/rules')).json()) as Array<{ id: string; yaml: string }>;
    assert.deepEqual(rules.map((r) => r.id).sort(), ['CANARY_ACCESS', 'CREDENTIAL_STUFFING', 'IMPOSSIBLE_TRAVEL']);
    assert.match(rules.find((r) => r.id === 'IMPOSSIBLE_TRAVEL')!.yaml, /type: value_count/);
  });

  it('GET /state does not persist to KV and production Pages fallback checks X-Lab-Router-Secret', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'sase-data-secops' });
    const res = await cloudRunCaller('sess_ro', kv)('GET', '/state');
    assert.equal(res.status, 200);
    assert.equal(await kv.get(buildKvKey('sess_ro')), null);

    const denied = await pagesOnRequest({
      request: new Request(`https://lab.0trust.dev${P}/state?session=sess_ro`),
      env: { ENVIRONMENT: 'production', LAB_SLUG: 'sase-data-secops', LAB_ROUTER_SECRET: 'secret-123', STATE_KV: kv }
    });
    assert.equal(denied.status, 403);
    assert.deepEqual(await denied.json(), { error: 'FORBIDDEN_DIRECT_ORIGIN' });

    const allowed = await pagesOnRequest({
      request: new Request(`https://lab.0trust.dev${P}/state?session=sess_ro`, { headers: { 'x-lab-router-secret': 'secret-123' } }),
      env: { ENVIRONMENT: 'production', LAB_SLUG: 'sase-data-secops', LAB_ROUTER_SECRET: 'secret-123', STATE_KV: kv }
    });
    assert.equal(allowed.status, 200);
  });
});
