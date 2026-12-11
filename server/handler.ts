import { useRealDlp } from '../services/dlp/dlp.ts';
import { parseHardenedJsonRequest, parseOrCreateTraceparent, sanitizeSessionId, type BaseCloudRunEnv, type StateStore } from '@c2pig/lab-runtime';
import { buildDecisionEvent, emitDecisionEvent } from '../services/telemetry/decisionEvent.ts';
import {
  ACTOR_ACTIONS,
  API_PREFIX,
  DEVICES,
  DNS_QUERIES,
  KYC_FIXTURES,
  TENANTS,
  TYLER_ACTIONS,
  type ActorActionId,
  type DeviceId,
  type DnsQuery,
  type KeyScope,
  type KycFixtureId,
  type TenantId,
  type TylerActionId
} from '../src/contracts/sdsContract.ts';
import { RULE_CATALOG } from '../services/sigma/rules.ts';
import { toSigmaYaml } from '../services/sigma/engine.ts';
import { verifySignature } from '../services/soar/tines.ts';
import {
  actorAction,
  createDefaultSessionState,
  devonReadDataset,
  devonReadTenants,
  executeShred,
  loadSessionState,
  meilingRequestErasure,
  recordTinesCallback,
  runStory,
  samiraAccess,
  samiraDirectOrigin,
  samiraDns,
  saveSessionState,
  setKeyScope,
  submitKyc,
  tylerAction,
  updatePolicies,
  type EngineDeps,
  type PolicyPatch,
  type SdsEnv
} from './engine/sdsEngine.ts';

export type SdsRuntimeEnv = BaseCloudRunEnv & SdsEnv;
export type DepsFactory = (env: SdsRuntimeEnv) => EngineDeps;

const NO_STORE = { 'Cache-Control': 'no-store' };
const bad = (error: string, extra: Record<string, unknown> = {}) => Response.json({ error, ...extra }, { status: 400, headers: NO_STORE });
const SIGMA_RULES = RULE_CATALOG.map((r) => ({ id: r.id, title: r.title, level: r.level, yaml: toSigmaYaml(r.definition) }));

/** One request handler shared by the Cloud Run (Hono) origin and the Cloudflare Pages Functions fallback. */
export async function handleSdsRequest(request: Request, env: SdsRuntimeEnv, makeDeps: DepsFactory): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '').replace(API_PREFIX, '') || '/';
  const method = request.method;
  const kv = env.STATE_KV as StateStore | undefined;
  const deps = makeDeps(env);

  if (path === '/state' && method === 'GET') {
    const sid = sanitizeSessionId(request.headers.get('x-session-id') || url.searchParams.get('session'));
    const readDeps = { ...deps, env: { ...deps.env, KMS_SANDBOX_FALLBACK: 'true' } };
    const state = await loadSessionState(kv, sid, readDeps);
    return Response.json(state, { headers: NO_STORE });
  }
  // Operator view: which parts run for real and which run on doubles. Modes only, never key material, URLs or secrets.
  if (path === '/status' && method === 'GET') {
    const signer = await deps.signer.getMode();
    const dlp = useRealDlp(env) ? 'gcp-cloud-dlp' : 'deterministic-sandbox';
    const soar = env.TINES_WEBHOOK_URL?.trim() && env.TINES_HMAC_SECRET?.trim() ? 'tines-configured' : 'local-soar-fallback';
    const revision = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.K_REVISION ?? 'local';
    return Response.json({ lab: 'sase-data-secops', revision, signer, dlp, soar, allReal: signer === 'gcp-cloud-kms' && dlp === 'gcp-cloud-dlp' && soar === 'tines-configured' }, { headers: NO_STORE });
  }
  if (path === '/sigma/rules' && method === 'GET') return Response.json(SIGMA_RULES, { headers: NO_STORE });

  if (method !== 'POST') return Response.json({ error: 'NOT_FOUND', path }, { status: 404 });

  // Signed Tines callback: HMAC-SHA256 over the raw body (x-tines-signature). Unsigned or bad signature -> 401.
  if (path === '/soar/callback') {
    const raw = await request.text();
    if (new TextEncoder().encode(raw).length > 8192) return Response.json({ error: 'PAYLOAD_TOO_LARGE' }, { status: 413 });
    if (!(await verifySignature(env.TINES_HMAC_SECRET, raw, request.headers.get('x-tines-signature')))) {
      return Response.json({ error: 'INVALID_SIGNATURE' }, { status: 401, headers: NO_STORE });
    }
    let body: { session_id?: string; incident_id?: string; story_run_guid?: string };
    try { body = JSON.parse(raw); } catch { return bad('INVALID_JSON'); }
    const sid = sanitizeSessionId(String(body.session_id || ''));
    const state = await loadSessionState(kv, sid, deps);
    if (!recordTinesCallback(state, String(body.incident_id || ''), String(body.story_run_guid || ''))) return Response.json({ error: 'INCIDENT_NOT_FOUND' }, { status: 404 });
    await saveSessionState(kv, state);
    return Response.json({ ok: true }, { headers: NO_STORE });
  }

  const parsed = await parseHardenedJsonRequest(request, { requireSessionId: true });
  if (!parsed.ok) return parsed.response;
  const trace = parseOrCreateTraceparent(request.headers.get('traceparent'));
  const tp = trace.traceparent;
  const headers = { ...NO_STORE, traceparent: tp };
  const sid = sanitizeSessionId(parsed.sessionId);
  const b = parsed.body;
  const state = await loadSessionState(kv, sid, deps);
  const reply = async (result: { httpStatus: number; outcomeCode?: string; state: typeof state }) => {
    await saveSessionState(kv, result.state);
    await emitDecisionEvent(buildDecisionEvent({ type: 'sds.decided', system: 'sase-data-secops', action: path, sessionId: sid, traceparent: tp, httpStatus: result.httpStatus, outcomeCode: result.outcomeCode ?? (result.httpStatus < 400 ? 'OK' : 'DENIED') }), typeof process !== 'undefined' ? process.env : {});
    return Response.json(result, { status: result.httpStatus, headers });
  };

  switch (path) {
    case '/reset': {
      const fresh = await createDefaultSessionState(sid, deps);
      await saveSessionState(kv, fresh);
      return Response.json(fresh, { headers });
    }
    // ── Security role (configuration + response only) ──
    case '/policy': {
      const next = await updatePolicies(state, (b.policies ?? b) as PolicyPatch, tp, deps);
      return reply({ httpStatus: 200, state: next });
    }
    case '/vault/scope': {
      const scope = String(b.keyScope || '') as KeyScope;
      if (scope !== 'shared-platform-kek' && scope !== 'per-tenant-kek') return bad('INVALID_KEY_SCOPE');
      return reply({ httpStatus: 200, state: await setKeyScope(state, scope, tp, deps) });
    }
    case '/vault/shred':
      return reply(await executeShred(state, String(b.erasureId || ''), tp, deps));
    case '/soar/run':
      return reply(await runStory(state, String(b.alertId || ''), tp, deps));
    // ── Op/Eng task screen ──
    case '/sase/access': {
      const device = String(b.device || '') as DeviceId;
      if (!(device in DEVICES)) return bad('INVALID_DEVICE');
      return reply(await samiraAccess(state, device, tp, deps));
    }
    case '/sase/origin-direct':
      return reply(await samiraDirectOrigin(state, tp, deps));
    case '/sase/dns': {
      const device = String(b.device || '') as DeviceId;
      const query = String(b.query || '') as DnsQuery;
      if (!(device in DEVICES) || !DNS_QUERIES.includes(query)) return bad('INVALID_DNS_QUERY');
      return reply(samiraDns(state, device, query, tp));
    }
    case '/dlp/kyc': {
      const fixtureId = String(b.fixtureId || '') as KycFixtureId;
      if (!(fixtureId in KYC_FIXTURES)) return bad('INVALID_FIXTURE');
      return reply(await submitKyc(state, fixtureId, tp, deps));
    }
    case '/bi/dataset':
      return reply(devonReadDataset(state, tp));
    case '/vault/erasure': {
      const tenantId = String(b.tenantId || '') as TenantId;
      if (!TENANTS.includes(tenantId)) return bad('INVALID_TENANT');
      return reply(meilingRequestErasure(state, tenantId, tp));
    }
    case '/vault/read':
      return reply(await devonReadTenants(state, tp, deps));
    case '/auth/tyler': {
      const actionId = String(b.actionId || '') as TylerActionId;
      if (!TYLER_ACTIONS.some((a) => a.id === actionId)) return bad('INVALID_ACTION');
      return reply(tylerAction(state, actionId, tp));
    }
    case '/auth/actor': {
      const actionId = String(b.actionId || '') as ActorActionId;
      if (!ACTOR_ACTIONS.some((a) => a.id === actionId)) return bad('INVALID_ACTION');
      return reply(actorAction(state, actionId, tp));
    }
    default:
      return Response.json({ error: 'NOT_FOUND', path }, { status: 404 });
  }
}
