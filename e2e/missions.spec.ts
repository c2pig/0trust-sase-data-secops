import { expect, test, type APIRequestContext } from '@playwright/test';

// Full mission journey over the API, through Cloudflare Access and the router, with the same E2E service token as journey.spec.ts.
// Against the live lab it also fails if Tines, Cloud DLP or Cloud KMS quietly fell back to a double.
//   E2E_BASE_URL=http://localhost:<port> npx playwright test missions   # local API, doubles allowed
const API = '/api/sase-data-secops';
const live = !/localhost|127\.0\.0\.1/.test(process.env.E2E_BASE_URL ?? 'https://lab.0trust.dev');

function lab(request: APIRequestContext) {
  const sid = `e2e_${Date.now().toString(36)}`;
  const headers = { 'X-Session-Id': sid };
  const state = async () => (await request.get(`${API}/state?session=${sid}`, { headers })).json();
  const post = async (path: string, body: Record<string, unknown>, status: number) => {
    const res = await request.post(`${API}${path}`, { headers, data: { session_id: sid, ...body }, timeout: 30_000 });
    expect(res.status(), `POST ${path} ${JSON.stringify(body)}`).toBe(status);
    return res.json();
  };
  return { post, state };
}

test('missions M1-M4 pass and reach the real Tines, DLP and KMS', async ({ request }) => {
  test.setTimeout(240_000);
  // A cold Cloud Run instance can exceed the router's limit on the first call, so wait until it is warm.
  await expect
    .poll(async () => (await request.get(`${API}/state?session=warmup`)).headers()['content-type'] ?? '', { timeout: 90_000, intervals: [1_000, 5_000, 10_000] })
    .toContain('json');
  const { post, state } = lab(request);

  const policy = (policies: Record<string, unknown>) => post('/policy', { policies }, 200);

  // M1 · device posture and shadow AI
  await post('/sase/access', { device: 'byod' }, 200);
  await policy({ sase: { requireDevicePosture: true, sinkholeShadowAi: true } });
  expect((await post('/sase/access', { device: 'byod' }, 403)).outcomeCode).toBe('ACCESS_DENIED');
  expect((await post('/sase/dns', { device: 'managed-warp', query: 'shadow-llm-upload.example' }, 200)).outcomeCode).toBe('NXDOMAIN');
  await post('/sase/access', { device: 'managed-warp' }, 200);
  await post('/sase/dns', { device: 'managed-warp', query: 'api.github.com' }, 200);

  // M2 · data loss prevention
  await post('/dlp/kyc', { fixtureId: 'kyc_aws_key' }, 200);
  await post('/dlp/kyc', { fixtureId: 'kyc_clean' }, 200);
  await policy({ data: { inspectSecrets: true, deidentifyPii: true } });
  expect((await post('/dlp/kyc', { fixtureId: 'kyc_aws_key' }, 403)).outcomeCode).toBe('DLP_SECRET_DETECTED');
  await post('/dlp/kyc', { fixtureId: 'kyc_clean' }, 200);
  expect((await post('/bi/dataset', {}, 200)).outcomeCode).toBe('TOKENS_ONLY');

  // M3 · crypto-shredding one tenant only
  await post('/vault/scope', { keyScope: 'per-tenant-kek' }, 200);
  const erasure = await post('/vault/erasure', { tenantId: 'tenant-apac-01' }, 202);
  expect((await post('/vault/shred', { erasureId: erasure.erasure.id }, 200)).outcomeCode).toBe('SHRED_SURGICAL');
  await post('/vault/read', {}, 200);

  // M4 · detect and contain
  await post('/auth/actor', { actionId: 'impossible_travel' }, 200);
  await post('/auth/actor', { actionId: 'attacker_api_call' }, 200);
  const enabled = await policy({ detection: { enabled: { IMPOSSIBLE_TRAVEL: true, CREDENTIAL_STUFFING: true, CANARY_ACCESS: true } } });
  const alert = enabled.state.alerts.find((a: { ruleId: string }) => a.ruleId === 'IMPOSSIBLE_TRAVEL');
  expect(alert, 'impossible travel alert').toBeTruthy();
  const { incident } = await post('/soar/run', { alertId: alert.id }, 200);
  expect((await post('/auth/actor', { actionId: 'impossible_travel' }, 403)).outcomeCode).toBe('WAF_ASN_BLOCKED');
  await post('/auth/tyler', { actionId: 'tokyo_dashboard' }, 200);

  const end = await state();
  for (const m of ['m1', 'm2', 'm3', 'm4']) expect(end.missionAudit[m].passed, `mission ${m}`).toBe(true);
  if (live) {
    expect(incident.mode, 'SOAR ran in Tines').toBe('tines-live');
    expect(end.incidents.find((i: { id: string }) => i.id === incident.id).callbackVerified, 'Tines reply signature').toBe(true);
    expect(end.kycRecords.map((r: { dlpMode: string }) => r.dlpMode)).toContain('gcp-cloud-dlp');
    expect(end.erasures[0].certificate.signer, 'shred receipt signer').toBe('gcp-cloud-kms');
  }
});
