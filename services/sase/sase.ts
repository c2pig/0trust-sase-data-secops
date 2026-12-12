import { withModule } from '@c2pig/lab-runtime';
import {
  DEVICES,
  PRIVATE_ORIGIN_HOST,
  type DeviceId,
  type DnsQuery,
  type SasePolicies
} from '../../src/contracts/sdsContract.ts';
import { hmacSha256Hex, safeEqual } from '../shared/crypto.ts';
import { kmsDerivedSecret, type KmsMacEnv } from '../shared/kmsMac.ts';

export interface SaseEnv extends KmsMacEnv {
  /** "true" refuses to run without the KMS MAC key. */
  CRYPTO_KEYS_FAIL_CLOSED?: string;
  ENVIRONMENT?: string;
}

/** Posture checks evaluated by the Access policy (Cloudflare One device posture rules). */
export function evaluatePosture(device: DeviceId): string[] {
  const d = DEVICES[device];
  const failures: string[] = [];
  if (!d.warpConnected) failures.push('WARP_NOT_CONNECTED');
  if (!d.diskEncrypted) failures.push('DISK_NOT_ENCRYPTED');
  if (!d.osSupported) failures.push('OS_BELOW_MINIMUM');
  if (!d.managed) failures.push('DEVICE_NOT_MANAGED');
  return failures;
}

// ───────────── Zero-ingress private origin: only accepts short-lived tunnel tokens minted by the gate ─────────────
const TOKEN_TTL_MS = 60_000;
let warnedLegacyKey = false;

/**
 * The tunnel signing key is derived by Cloud KMS (GCP_KMS_MAC_KEY_VERSION, macSign), so it is never stored and is
 * separate from LAB_ROUTER_SECRET. Without KMS (CI, tests, Pages fallback) a fixed sandbox key is used; with
 * CRYPTO_KEYS_FAIL_CLOSED=true a missing KMS key is an error, and a production fallback logs a warning.
 */
export const tunnelKey = async (env: SaseEnv): Promise<string> => {
  const derived = await kmsDerivedSecret(env, 'sase-tunnel-hmac-v1');
  if (derived) return `sase-tunnel|${derived}`;
  if (env.CRYPTO_KEYS_FAIL_CLOSED === 'true') throw new Error('KMS_MAC_KEY_MISSING');
  if (env.ENVIRONMENT === 'production' && !warnedLegacyKey) {
    warnedLegacyKey = true;
    console.warn('[sase-data-secops] GCP_KMS_MAC_KEY_VERSION is unset; using the sandbox tunnel key');
  }
  return 'sase-tunnel|0trust-sds-sandbox-tunnel-key';
};

export async function mintTunnelToken(env: SaseEnv, sessionId: string, device: DeviceId, now = Date.now()): Promise<string> {
  const exp = now + TOKEN_TTL_MS;
  const payload = `${sessionId}.${device}.${exp}`;
  return `${payload}.${await hmacSha256Hex(await tunnelKey(env), payload)}`;
}

export async function verifyTunnelToken(env: SaseEnv, sessionId: string, token: string | null, now = Date.now()): Promise<boolean> {
  if (!token) return false;
  const parts = token.split('.');
  if (parts.length !== 4) return false;
  const [sid, device, exp, mac] = parts;
  if (sid !== sessionId || !(device in DEVICES) || Number(exp) < now) return false;
  return safeEqual(mac, await hmacSha256Hex(await tunnelKey(env), `${sid}.${device}.${exp}`));
}

/** The private ERP origin. Without a valid tunnel token it is unreachable (401 ORIGIN_IAM_LOCKED). */
async function privateOriginInner(env: SaseEnv, sessionId: string, token: string | null): Promise<{ status: number; outcomeCode: string; body: string }> {
  if (!(await verifyTunnelToken(env, sessionId, token))) return { status: 401, outcomeCode: 'ORIGIN_IAM_LOCKED', body: 'no valid SASE tunnel token' };
  return { status: 200, outcomeCode: 'ORIGIN_OK', body: `${PRIVATE_ORIGIN_HOST} · Q4 close workbook (synthetic)` };
}

export interface AccessDecision {
  httpStatus: number;
  outcomeCode: string;
  postureFailures: string[];
  tunnelTokenIssued: boolean;
  originStatus: number | null;
}

/** Access gate: posture -> tunnel token -> private origin. Broken default: token is minted without a posture rule. */
async function accessPrivateAppInner(env: SaseEnv, policies: SasePolicies, sessionId: string, device: DeviceId): Promise<AccessDecision> {
  const postureFailures = evaluatePosture(device);
  if (policies.requireDevicePosture && postureFailures.length > 0) {
    return { httpStatus: 403, outcomeCode: 'ACCESS_DENIED', postureFailures, tunnelTokenIssued: false, originStatus: null };
  }
  const token = await mintTunnelToken(env, sessionId, device);
  const origin = await privateOrigin(env, sessionId, token);
  return {
    httpStatus: origin.status,
    outcomeCode: origin.status === 200 ? (postureFailures.length ? 'ACCESS_GRANTED_NO_POSTURE_CHECK' : 'ACCESS_GRANTED') : origin.outcomeCode,
    postureFailures,
    tunnelTokenIssued: true,
    originStatus: origin.status
  };
}

// ───────────── Gateway DNS resolver ─────────────
const DNS_CATALOG: Record<DnsQuery, { answer: string; category: string }> = {
  'api.github.com': { answer: '140.82.112.6', category: 'Technology / Developer Tools' },
  'shadow-llm-upload.example': { answer: '203.0.113.66', category: 'Unapproved AI / Data Upload' }
};

export function resolveDns(policies: SasePolicies, query: DnsQuery): { rcode: 'NOERROR' | 'NXDOMAIN'; answer: string; category: string; policy: 'allow' | 'block-sinkhole' } {
  const entry = DNS_CATALOG[query];
  if (policies.sinkholeShadowAi && entry.category === 'Unapproved AI / Data Upload') {
    return { rcode: 'NXDOMAIN', answer: '0.0.0.0', category: entry.category, policy: 'block-sinkhole' };
  }
  return { rcode: 'NOERROR', answer: entry.answer, category: entry.category, policy: 'allow' };
}

/** Module-level span for the service map. */
export function accessPrivateApp(...args: Parameters<typeof accessPrivateAppInner>) {
  return withModule('sase', () => accessPrivateAppInner(...args));
}

/** Module-level span for the service map. */
export function privateOrigin(...args: Parameters<typeof privateOriginInner>) {
  return withModule('sase', () => privateOriginInner(...args));
}
