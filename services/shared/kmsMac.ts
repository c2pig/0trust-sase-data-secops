import { getGcpAccessToken, type GcpAuthEnv, tracedFetch } from '@c2pig/lab-runtime';
import { fromB64, toB64, utf8 } from './crypto.ts';

export interface KmsMacEnv extends GcpAuthEnv {
  /** projects/../cryptoKeys/key-sase-mac/cryptoKeyVersions/1 (HMAC_SHA256). Pinned so derived keys stay stable. */
  GCP_KMS_MAC_KEY_VERSION?: string;
  /** "true" forces the offline doubles (CI / Pages fallback). */
  KMS_SANDBOX_FALLBACK?: string;
  CRYPTO_KEYS_FAIL_CLOSED?: string;
  ENVIRONMENT?: string;
}

type MacSigner = (keyVersion: string, data: Uint8Array, env: KmsMacEnv) => Promise<Uint8Array>;

const cache = new Map<string, string>();
let warned = false;

const kmsMacSign: MacSigner = async (keyVersion, data, env) => {
  const token = await getGcpAccessToken(env);
  if (!token) throw new Error('GCP_KMS_NO_TOKEN');
  const res = await tracedFetch('kms', `https://cloudkms.googleapis.com/v1/${keyVersion}:macSign`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ data: toB64(data) }),
    signal: AbortSignal.timeout(4000)
  });
  const body = (await res.json()) as { mac?: string };
  if (!res.ok || !body.mac) throw new Error(`GCP_KMS_MAC_SIGN_HTTP_${res.status}`);
  return fromB64(body.mac);
};

let signer: MacSigner = kmsMacSign;

/**
 * A stable 32-byte secret derived by Cloud KMS: macSign(label) with a pinned HMAC_SHA256 key version.
 * The key never leaves KMS and nothing is stored in Secret Manager. Domain-separated by `label`.
 * Returns null when the KMS MAC key is not configured (or the offline double is forced), so callers can fall back.
 */
export async function kmsDerivedSecret(env: KmsMacEnv, label: string): Promise<string | null> {
  const version = env.GCP_KMS_MAC_KEY_VERSION?.trim();
  if (!version || env.KMS_SANDBOX_FALLBACK === 'true') return null;
  const cacheKey = `${version}|${label}`;
  const hit = cache.get(cacheKey);
  if (hit) return hit;
  try {
    const mac = await signer(version, utf8(`0trust-sase-data-secops|${label}`), env);
    const b64 = toB64(mac);
    cache.set(cacheKey, b64);
    return b64;
  } catch (err) {
    if (env.CRYPTO_KEYS_FAIL_CLOSED === 'true') throw err;
    if (env.ENVIRONMENT === 'production' && !warned) {
      warned = true;
      console.warn('[sase-data-secops] KMS MAC key unavailable, falling back to the legacy key source:', err instanceof Error ? err.message : 'unknown');
    }
    return null;
  }
}

/** Test hooks. */
export function setKmsMacSignerForTests(fn: MacSigner | null): void {
  signer = fn ?? kmsMacSign;
  cache.clear();
  warned = false;
}
