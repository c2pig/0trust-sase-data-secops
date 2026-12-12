import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import { deidentifyPii, inspectText, resetDlpCacheForTests } from '../services/dlp/dlp.ts';
import { ShredSigner } from '../services/kms/signer.ts';
import { provisionVault, readTenant, shredTenantKek } from '../services/kms/vault.ts';
import { accessPrivateApp, mintTunnelToken, privateOrigin, verifyTunnelToken } from '../services/sase/sase.ts';
import { evaluateCondition, evaluateCorrelation, matchRule } from '../services/sigma/engine.ts';
import { BASE_RULES, CORRELATIONS } from '../services/sigma/rules.ts';
import { dispatchTinesStory, signBody } from '../services/soar/tines.ts';
import { fromB64, toB64 } from '../services/shared/crypto.ts';
import { setKmsMacSignerForTests } from '../services/shared/kmsMac.ts';

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
  resetDlpCacheForTests();
});

type Captured = { url: string; body: any };
/** Fake GCP: Cloud KMS encrypt/decrypt (identity + AAD check) and Cloud DLP inspect/deidentify. */
function fakeGcp(captured: Captured[]) {
  const store = new Map<string, string>();
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    captured.push({ url, body });
    if (url.endsWith(':encrypt')) {
      const ct = toB64(fromB64(body.plaintext).reverse());
      store.set(ct, `${body.plaintext}|${body.additionalAuthenticatedData ?? ''}`);
      return Response.json({ ciphertext: ct });
    }
    if (url.endsWith(':decrypt')) {
      const [pt, aad] = (store.get(body.ciphertext) ?? '|').split('|');
      if (aad !== (body.additionalAuthenticatedData ?? '')) return Response.json({ error: 'AAD' }, { status: 400 });
      return Response.json({ plaintext: pt });
    }
    if (url.endsWith('content:inspect')) {
      const m = /AKIA[0-9A-Z]{16}/.exec(body.item.value);
      return Response.json({ result: { findings: m ? [{ infoType: { name: 'AWS_ACCESS_KEY_ID' }, likelihood: 'VERY_LIKELY', quote: m[0] }] : [] } });
    }
    if (url.endsWith('content:deidentify')) {
      const values = body.item.table.rows[0].values.map((v: { stringValue: string }) => ({ stringValue: Buffer.from(`siv:${v.stringValue}`).toString('base64') }));
      return Response.json({ item: { table: { headers: body.item.table.headers, rows: [{ values }] } } });
    }
    return Response.json({}, { status: 404 });
  }) as typeof fetch;
}

const REAL = { GCP_ACCESS_TOKEN: 'test-token', GCP_PROJECT_ID: 'proj-x', GCP_KMS_ROOT_KEY: 'projects/proj-x/locations/us-central1/keyRings/kr/cryptoKeys/key-byok-root', LAB_ROUTER_SECRET: 's3cret' };

describe('Cloud DLP adapter', () => {
  it('calls real content.inspect with the AWS custom infoType and masks quotes', async () => {
    const cap: Captured[] = [];
    fakeGcp(cap);
    const r = await inspectText(REAL, 'key AKIA4Q7ZJ3XLMN2PQRST here');
    assert.equal(r.mode, 'gcp-cloud-dlp');
    assert.equal(cap[0].url, 'https://dlp.googleapis.com/v2/projects/proj-x/locations/global/content:inspect');
    assert.equal(cap[0].body.inspectConfig.customInfoTypes[0].infoType.name, 'AWS_ACCESS_KEY_ID');
    assert.equal(r.findings[0].infoType, 'AWS_ACCESS_KEY_ID');
    assert.ok(!r.findings[0].quote.includes('4Q7ZJ3XLMN2PQ'));
  });

  it('calls content.deidentify with a KMS-wrapped CRYPTO_DETERMINISTIC key and returns tok_*', async () => {
    const cap: Captured[] = [];
    fakeGcp(cap);
    const rec = { fullName: 'Aiko Watanabe', email: 'a@example.jp', phone: '+81', nationalId: 'JP-1' };
    const r = await deidentifyPii(REAL, rec);
    assert.equal(r.mode, 'gcp-cloud-dlp');
    const de = cap.find((c) => c.url.endsWith('content:deidentify'))!;
    const keyLoc = /\/locations\/([^/]+)\//.exec(REAL.GCP_KMS_ROOT_KEY!)![1];
    assert.equal(de.url, `https://dlp.googleapis.com/v2/projects/proj-x/locations/${keyLoc}/content:deidentify`, 'deidentify runs in the KMS key location');
    const cfg = de.body.deidentifyConfig.recordTransformations.fieldTransformations[0].primitiveTransformation.cryptoDeterministicConfig;
    assert.equal(cfg.cryptoKey.kmsWrapped.cryptoKeyName, REAL.GCP_KMS_ROOT_KEY);
    assert.ok(cfg.cryptoKey.kmsWrapped.wrappedKey);
    for (const v of Object.values(r.tokens)) assert.match(v, /^tok_[A-Za-z0-9_-]+$/);
    await deidentifyPii(REAL, rec);
    assert.equal(cap.filter((c) => c.url.endsWith(':encrypt')).length, 1, 'wrapped token key is cached');
  });

  it('falls back deterministically when DLP is unreachable', async () => {
    globalThis.fetch = (async () => { throw new Error('offline'); }) as typeof fetch;
    const r = await inspectText(REAL, 'AKIA4Q7ZJ3XLMN2PQRST');
    assert.equal(r.mode, 'deterministic-sandbox');
    assert.equal(r.findings[0].infoType, 'AWS_ACCESS_KEY_ID');
    const a = await deidentifyPii({ DLP_SANDBOX_FALLBACK: 'true' }, { fullName: 'x', email: 'y', phone: 'z', nationalId: 'w' });
    const b = await deidentifyPii({ DLP_SANDBOX_FALLBACK: 'true' }, { fullName: 'x', email: 'y', phone: 'z', nationalId: 'w' });
    assert.deepEqual(a.tokens, b.tokens);
  });
});

describe('BYOK vault (Cloud KMS root + WebCrypto envelope)', () => {
  it('wraps per-tenant KEKs with Cloud KMS (AAD-bound) and shreds one tenant surgically', async () => {
    const cap: Captured[] = [];
    fakeGcp(cap);
    const v = await provisionVault(REAL, 'sid1', 'per-tenant-kek', 1);
    assert.equal(v.keks.length, 3);
    assert.ok(v.keks.every((k) => k.rootMode === 'gcp-cloud-kms'));
    assert.equal(cap.filter((c) => c.url.endsWith(':encrypt')).length, 3);
    shredTenantKek(v, 'tenant-apac-01');
    assert.equal((await readTenant(REAL, 'sid1', v, 'tenant-apac-01')).httpStatus, 410);
    const emea = await readTenant(REAL, 'sid1', v, 'tenant-emea-99');
    assert.equal(emea.httpStatus, 200);
    assert.match(emea.plaintextPreview!, /Lena Fischer/);
    // A KEK cannot be unwrapped under another session's AAD.
    assert.equal((await readTenant(REAL, 'other-session', v, 'tenant-emea-99')).httpStatus, 502);
  });

  it('shared platform KEK: one shred revokes every tenant', async () => {
    const v = await provisionVault({ KMS_SANDBOX_FALLBACK: 'true' }, 'sid2', 'shared-platform-kek', 1);
    assert.equal(v.keks.length, 1);
    assert.deepEqual(shredTenantKek(v, 'tenant-apac-01').affected, ['tenant-apac-01', 'tenant-emea-99', 'tenant-amer-42']);
  });

  it('shred certificates verify (ES256)', async () => {
    const s = new ShredSigner({ KMS_SANDBOX_FALLBACK: 'true' });
    const c = await s.sign('crypto-shred+jwt', { sub: 'tenant-apac-01' });
    assert.equal(c.signer, 'ephemeral-p256-sandbox');
    assert.equal((await s.verify(c.jws)).valid, true);
    assert.equal((await s.verify(c.jws.slice(0, -4) + 'AAAA')).valid, false);
  });

  it('ShredSigner clears cached init on failure and throws when KMS_FAIL_CLOSED=true', async () => {
    let fail = true;
    const realFetch = globalThis.fetch;
    const { publicKey } = await import('node:crypto').then((m) => m.generateKeyPairSync('ec', { namedCurve: 'P-256' }));
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.includes('metadata.google.internal')) return Response.json({ access_token: 'tok', expires_in: 3600 });
      if (url.endsWith('/publicKey')) {
        if (fail) return new Response('err', { status: 500 });
        return Response.json({ pem: publicKey.export({ type: 'spki', format: 'pem' }) });
      }
      return new Response('nope', { status: 404 });
    }) as typeof fetch;
    try {
      const s = new ShredSigner({
        GCP_KMS_SIGN_KEY_VERSION: 'projects/proj-x/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1',
        KMS_FAIL_CLOSED: 'true'
      });
      await assert.rejects(() => s.getMode(), /KMS_INIT_FAILED:sase-data-secops:GCP_KMS_HTTP_500/);
      fail = false;
      assert.equal(await s.getMode(), 'gcp-cloud-kms');
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});

describe('SASE tunnel key separation', () => {
  it('prefers the dedicated key and ignores the router secret when it is set', async () => {
    const a = { SASE_TUNNEL_HMAC_KEY: 'dedicated', LAB_ROUTER_SECRET: 'r1' };
    const tok = await mintTunnelToken(a, 'sid', 'managed-warp');
    assert.equal(await verifyTunnelToken({ SASE_TUNNEL_HMAC_KEY: 'dedicated', LAB_ROUTER_SECRET: 'r2' }, 'sid', tok), true);
    assert.equal(await verifyTunnelToken({ SASE_TUNNEL_HMAC_KEY: 'other', LAB_ROUTER_SECRET: 'r1' }, 'sid', tok), false);
  });
  it('fails closed without the dedicated key when CRYPTO_KEYS_FAIL_CLOSED=true', async () => {
    await assert.rejects(mintTunnelToken({ LAB_ROUTER_SECRET: 'r', CRYPTO_KEYS_FAIL_CLOSED: 'true' }, 'sid', 'managed-warp'), /SASE_TUNNEL_HMAC_KEY_MISSING/);
  });
});

describe('KMS-derived keys (no stored secret)', () => {
  afterEach(() => setKmsMacSignerForTests(null));
  const v = 'projects/p/locations/l/keyRings/r/cryptoKeys/key-sase-mac/cryptoKeyVersions/1';
  const fake = async (_v: string, data: Uint8Array) => new Uint8Array(await crypto.subtle.digest('SHA-256', data.slice().buffer));
  it('mints and verifies tunnel tokens with the KMS-derived key and ignores env keys', async () => {
    setKmsMacSignerForTests(fake);
    const env = { GCP_KMS_MAC_KEY_VERSION: v, SASE_TUNNEL_HMAC_KEY: 'ignored', CRYPTO_KEYS_FAIL_CLOSED: 'true' };
    const tok = await mintTunnelToken(env, 'sid', 'managed-warp');
    assert.equal(await verifyTunnelToken({ GCP_KMS_MAC_KEY_VERSION: v, SASE_TUNNEL_HMAC_KEY: 'different' }, 'sid', tok), true);
    assert.equal(await verifyTunnelToken({ SASE_TUNNEL_HMAC_KEY: 'ignored' }, 'sid', tok), false);
  });
  it('fails closed when KMS errors and CRYPTO_KEYS_FAIL_CLOSED=true', async () => {
    setKmsMacSignerForTests(async () => { throw new Error('GCP_KMS_MAC_SIGN_HTTP_403'); });
    await assert.rejects(mintTunnelToken({ GCP_KMS_MAC_KEY_VERSION: v, CRYPTO_KEYS_FAIL_CLOSED: 'true' }, 'sid', 'managed-warp'), /GCP_KMS_MAC_SIGN_HTTP_403/);
  });
  it('falls back to the dedicated key when KMS errors and not fail-closed', async () => {
    setKmsMacSignerForTests(async () => { throw new Error('boom'); });
    const env = { GCP_KMS_MAC_KEY_VERSION: v, SASE_TUNNEL_HMAC_KEY: 'dedicated' };
    const tok = await mintTunnelToken(env, 'sid', 'managed-warp');
    assert.equal(await verifyTunnelToken({ SASE_TUNNEL_HMAC_KEY: 'dedicated' }, 'sid', tok), true);
  });
});

describe('SASE zero-ingress origin', () => {
  it('origin only accepts fresh, session-bound tunnel tokens', async () => {
    const env = { LAB_ROUTER_SECRET: 'k' };
    const tok = await mintTunnelToken(env, 'sid', 'managed-warp');
    assert.equal(await verifyTunnelToken(env, 'sid', tok), true);
    assert.equal(await verifyTunnelToken(env, 'sid2', tok), false);
    assert.equal(await verifyTunnelToken({ LAB_ROUTER_SECRET: 'other' }, 'sid', tok), false);
    assert.equal(await verifyTunnelToken(env, 'sid', tok, Date.now() + 120_000), false);
    assert.equal((await privateOrigin(env, 'sid', null)).status, 401);
    assert.equal((await accessPrivateApp(env, { requireDevicePosture: true, sinkholeShadowAi: false }, 'sid', 'byod')).httpStatus, 403);
  });
});

describe('Sigma engine', () => {
  it('parses conditions with and/or/not/parentheses', () => {
    const v = { a: true, b: false, c: true };
    assert.equal(evaluateCondition('a and not b', (id) => v[id as keyof typeof v]), true);
    assert.equal(evaluateCondition('(a and b) or not c', (id) => v[id as keyof typeof v]), false);
    assert.throws(() => evaluateCondition('a and (b', () => true));
  });

  it('canary rule honours its filter', () => {
    const canary = BASE_RULES.find((r) => r.name === 'canary_access')!;
    assert.equal(matchRule({ at: '', action: 'file_read', object: '/finance/canary-payroll.xlsx', user: 'x' }, canary), true);
    assert.equal(matchRule({ at: '', action: 'file_read', object: '/finance/canary-payroll.xlsx', user: 'svc-canary-monitor@fincore.example' }, canary), false);
  });

  it('event_count and value_count correlations respect the timespan', () => {
    const t = Date.parse('2026-12-07T10:00:00Z');
    const fails = Array.from({ length: 10 }, (_, i) => ({ at: new Date(t + i * 1000).toISOString(), action: 'login', outcome: 'failure', src_ip: '203.0.113.77' }));
    assert.equal(evaluateCorrelation(fails, CORRELATIONS.CREDENTIAL_STUFFING, BASE_RULES).length, 1);
    assert.equal(evaluateCorrelation(fails.slice(1), CORRELATIONS.CREDENTIAL_STUFFING, BASE_RULES).length, 0);
    const spread = fails.map((e, i) => ({ ...e, at: new Date(t + i * 60_000).toISOString() }));
    assert.equal(evaluateCorrelation(spread, CORRELATIONS.CREDENTIAL_STUFFING, BASE_RULES).length, 0, '10 failures over 9 min is outside 5m');
    const logins = [
      { at: new Date(t).toISOString(), action: 'login', outcome: 'success', user: 'tyler', geo_country: 'JP' },
      { at: new Date(t + 4 * 60_000).toISOString(), action: 'login', outcome: 'success', user: 'tyler', geo_country: 'NG' }
    ];
    assert.equal(evaluateCorrelation(logins, CORRELATIONS.IMPOSSIBLE_TRAVEL, BASE_RULES)[0].value, 2);
    assert.equal(evaluateCorrelation([logins[0], { ...logins[1], at: new Date(t + 2 * 3_600_000).toISOString() }], CORRELATIONS.IMPOSSIBLE_TRAVEL, BASE_RULES).length, 0);
  });
});

describe('Tines SOAR webhook', () => {
  const payload = { incident_id: 'inc1', alert_id: 'a1', rule: 'IMPOSSIBLE_TRAVEL', user: 'tyler.brooks@fincore.example', actions: [], session_ref: 's' };

  it('signs the request, verifies the signed response and reads story_run_guid', async () => {
    let seen: Record<string, string> = {};
    const reply = JSON.stringify({ story_run_guid: 'guid-123' });
    const fake = (async (_u: RequestInfo | URL, init?: RequestInit) => {
      seen = init!.headers as Record<string, string>;
      return new Response(reply, { status: 200, headers: { 'x-tines-signature': await signBody('h', reply) } });
    }) as typeof fetch;
    const r = await dispatchTinesStory({ TINES_WEBHOOK_URL: 'https://tenant.tines.com/webhook/abc/def', TINES_HMAC_SECRET: 'h' }, payload, fake);
    assert.equal(r.mode, 'tines-live');
    assert.equal(r.storyRunGuid, 'guid-123');
    assert.equal(r.callbackVerified, true);
    assert.equal(seen['x-0trust-signature'], await signBody('h', JSON.stringify(payload)));
  });

  it('falls back locally when unset, non-Tines, failing or slower than 4s', async () => {
    assert.equal((await dispatchTinesStory({}, payload)).fallbackReason, 'TINES_WEBHOOK_URL_UNSET');
    assert.equal((await dispatchTinesStory({ TINES_WEBHOOK_URL: 'https://evil.example/x' }, payload)).fallbackReason, 'TINES_WEBHOOK_URL_NOT_TINES');
    const ok = (async () => new Response('{}')) as typeof fetch;
    assert.equal((await dispatchTinesStory({ TINES_WEBHOOK_URL: 'https://wf--tenant.3b.run/webhook' }, payload, ok)).mode, 'tines-live');
    const err500 = (async () => new Response('x', { status: 500 })) as typeof fetch;
    assert.equal((await dispatchTinesStory({ TINES_WEBHOOK_URL: 'https://t.tines.com/w' }, payload, err500)).fallbackReason, 'TINES_HTTP_500');
    const slow = ((_u: RequestInfo | URL, init?: RequestInit) =>
      new Promise<Response>((_, rej) => init!.signal!.addEventListener('abort', () => rej(Object.assign(new Error('t'), { name: 'TimeoutError' }))))) as typeof fetch;
    const keepAlive = setInterval(() => {}, 1000); // AbortSignal.timeout timers are unref'd
    const t0 = Date.now();
    const r = await dispatchTinesStory({ TINES_WEBHOOK_URL: 'https://t.tines.com/w' }, payload, slow);
    assert.equal(r.fallbackReason, 'TINES_TIMEOUT_4S');
    clearInterval(keepAlive);
    assert.ok(Date.now() - t0 < 5000);
  });
});
