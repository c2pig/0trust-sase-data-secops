import { getGcpAccessToken, type GcpAuthEnv, tracedFetch, withModule } from '@c2pig/lab-runtime';
import { PII_FIELDS, type DlpFinding, type DlpMode, type KycRecordInput, type PiiField } from '../../src/contracts/sdsContract.ts';
import { kmsDerivedSecret, type KmsMacEnv } from '../shared/kmsMac.ts';
import { fromB64, hkdfBytes, hmacSha256Hex, toB64, toB64Url } from '../shared/crypto.ts';

export interface DlpEnv extends GcpAuthEnv, KmsMacEnv {
  GCP_PROJECT_ID?: string;
  /** KMS key (key-byok-root) that wraps the CRYPTO_DETERMINISTIC token key for content.deidentify. */
  GCP_KMS_ROOT_KEY?: string;
  /** Dedicated seed for the deterministic token key. Preferred; the router secret is only a legacy fallback. */
  DLP_TOKEN_KEY_SEED?: string;
  LAB_ROUTER_SECRET?: string;
  /** "true" refuses to derive the token key from anything but DLP_TOKEN_KEY_SEED. */
  CRYPTO_KEYS_FAIL_CLOSED?: string;
  ENVIRONMENT?: string;
  /** "true" = deterministic offline DLP double (CI / Pages fallback / no GCP). */
  DLP_SANDBOX_FALLBACK?: string;
  /** "true" fails closed instead of falling back to deterministic sandbox DLP on errors. */
  DLP_FAIL_CLOSED?: string;
}

/** Custom regex infoType (real Cloud DLP customInfoTypes) + built-in AWS_CREDENTIALS detector. */
export const AWS_ACCESS_KEY_REGEX = '\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b';
const AWS_SECRET_REGEX = '\\b[A-Za-z0-9/+]{40}\\b';

export function useRealDlp(env: DlpEnv): boolean {
  return env.DLP_SANDBOX_FALLBACK !== 'true' && Boolean(env.GCP_PROJECT_ID?.trim());
}

/**
 * DLP processing location. A KMS-wrapped crypto key must live in the same location as the
 * DLP request, so content.deidentify runs in the key's region (e.g. us-central1).
 */
export function dlpLocation(env: DlpEnv, op: 'inspect' | 'deidentify'): string {
  if (op !== 'deidentify') return 'global';
  return /\/locations\/([^/]+)\//.exec(env.GCP_KMS_ROOT_KEY ?? '')?.[1] ?? 'global';
}

async function dlpCall(env: DlpEnv, op: 'inspect' | 'deidentify', body: unknown): Promise<Record<string, unknown>> {
  const token = await getGcpAccessToken(env);
  if (!token) throw new Error('GCP_DLP_NO_TOKEN');
  const res = await tracedFetch('dlp', `https://dlp.googleapis.com/v2/projects/${env.GCP_PROJECT_ID}/locations/${dlpLocation(env, op)}/content:${op}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(4000)
  });
  if (!res.ok) {
    // API error text only (no request payload), trimmed, so the fallback warning says why.
    const detail = await res
      .json()
      .then((b: { error?: { message?: string } }) => b?.error?.message ?? '')
      .catch(() => '');
    throw new Error(`GCP_DLP_${op.toUpperCase()}_HTTP_${res.status}${detail ? `: ${String(detail).slice(0, 200)}` : ''}`);
  }
  return (await res.json()) as Record<string, unknown>;
}

function sandboxInspect(text: string): DlpFinding[] {
  const out: DlpFinding[] = [];
  for (const m of text.matchAll(new RegExp(AWS_ACCESS_KEY_REGEX, 'g'))) out.push({ infoType: 'AWS_ACCESS_KEY_ID', likelihood: 'VERY_LIKELY', quote: m[0] });
  for (const m of text.matchAll(new RegExp(AWS_SECRET_REGEX, 'g'))) out.push({ infoType: 'AWS_SECRET_ACCESS_KEY', likelihood: 'LIKELY', quote: m[0] });
  return out;
}

export interface InspectResult {
  findings: DlpFinding[];
  mode: DlpMode;
  raw?: unknown;
  fallbackReason?: string;
}

/** content.inspect over free text. Quotes are masked before they leave this function. */
async function inspectTextInner(env: DlpEnv, text: string): Promise<InspectResult> {
  const mask = (q: string) => (q.length > 8 ? `${q.slice(0, 4)}${'•'.repeat(Math.min(12, q.length - 8))}${q.slice(-4)}` : '••••');
  if (useRealDlp(env)) {
    try {
      const raw = await dlpCall(env, 'inspect', {
        item: { value: text },
        inspectConfig: {
          infoTypes: [{ name: 'AWS_CREDENTIALS' }],
          customInfoTypes: [
            { infoType: { name: 'AWS_ACCESS_KEY_ID' }, regex: { pattern: AWS_ACCESS_KEY_REGEX }, likelihood: 'VERY_LIKELY' }
          ],
          minLikelihood: 'POSSIBLE',
          includeQuote: true
        }
      });
      const findings = ((raw.result as { findings?: Array<{ infoType?: { name?: string }; likelihood?: string; quote?: string }> })?.findings ?? []).map((f) => ({
        infoType: f.infoType?.name ?? 'UNKNOWN',
        likelihood: f.likelihood ?? 'POSSIBLE',
        quote: mask(f.quote ?? '')
      }));
      return { findings, mode: 'gcp-cloud-dlp', raw: { findingCount: findings.length, infoTypes: findings.map((f) => f.infoType) } };
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'unknown';
      if (env.DLP_FAIL_CLOSED === 'true') throw new Error(`DLP_INSPECT_FAIL_CLOSED:${reason}`);
      console.warn('[dlp] content.inspect failed, using deterministic sandbox:', reason);
      return { findings: sandboxInspect(text).map((f) => ({ ...f, quote: mask(f.quote) })), mode: 'deterministic-sandbox', fallbackReason: reason };
    }
  }
  return { findings: sandboxInspect(text).map((f) => ({ ...f, quote: mask(f.quote) })), mode: 'deterministic-sandbox' };
}

// H7: Domain-separated HKDF from DLP_TOKEN_KEY_SEED. The LAB_ROUTER_SECRET fallback is legacy: it couples router
// secret rotation to token validity and widens a router-secret leak. CRYPTO_KEYS_FAIL_CLOSED=true refuses it.
let warnedLegacySeed = false;
async function tokenKeyBytes(env: DlpEnv): Promise<Uint8Array<ArrayBuffer>> {
  const derived = await kmsDerivedSecret(env, 'dlp-token-seed-v1');
  if (derived) return hkdfBytes(derived, '0trust-sase-data-secops', 'dlp-crypto-deterministic-token-key-v1');
  if (!env.DLP_TOKEN_KEY_SEED) {
    if (env.CRYPTO_KEYS_FAIL_CLOSED === 'true') throw new Error('DLP_TOKEN_KEY_SEED_MISSING');
    if (env.ENVIRONMENT === 'production' && !warnedLegacySeed) {
      warnedLegacySeed = true;
      console.warn('[sase-data-secops] DLP_TOKEN_KEY_SEED is unset; deriving the token key from LAB_ROUTER_SECRET (legacy fallback)');
    }
  }
  const seed = env.DLP_TOKEN_KEY_SEED || env.LAB_ROUTER_SECRET || '0trust-sds-sandbox-token-seed';
  return hkdfBytes(seed, '0trust-sase-data-secops', 'dlp-crypto-deterministic-token-key-v1');
}

let wrappedTokenKey: { forKey: string; b64: string } | null = null;

async function kmsWrappedTokenKey(env: DlpEnv): Promise<string> {
  if (wrappedTokenKey && wrappedTokenKey.forKey === env.GCP_KMS_ROOT_KEY) return wrappedTokenKey.b64;
  const token = await getGcpAccessToken(env);
  if (!token) throw new Error('GCP_KMS_NO_TOKEN');
  const res = await tracedFetch('kms', `https://cloudkms.googleapis.com/v1/${env.GCP_KMS_ROOT_KEY}:encrypt`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ plaintext: toB64(await tokenKeyBytes(env)) }),
    signal: AbortSignal.timeout(4000)
  });
  const body = (await res.json()) as { ciphertext?: string };
  if (!res.ok || !body.ciphertext) throw new Error(`GCP_KMS_WRAP_TOKEN_KEY_HTTP_${res.status}`);
  wrappedTokenKey = { forKey: env.GCP_KMS_ROOT_KEY!, b64: body.ciphertext };
  return body.ciphertext;
}

/** Normalize a DLP CRYPTO_DETERMINISTIC surrogate (base64 AES-SIV) into a URL-safe tok_* token. */
export function toToken(surrogateB64: string): string {
  return `tok_${toB64Url(fromB64(surrogateB64)).slice(0, 32)}`;
}

export interface DeidentifyResult {
  tokens: Record<PiiField, string>;
  mode: DlpMode;
  fallbackReason?: string;
}

/**
 * content.deidentify (recordTransformations · cryptoDeterministicConfig, KMS-wrapped key) over the PII columns.
 * Same input -> same tok_* (joinable for BI) without exposing the raw value.
 */
async function deidentifyPiiInner(env: DlpEnv, record: Pick<KycRecordInput, PiiField>): Promise<DeidentifyResult> {
  if (useRealDlp(env) && env.GCP_KMS_ROOT_KEY?.trim()) {
    try {
      const raw = await dlpCall(env, 'deidentify', {
        item: { table: { headers: PII_FIELDS.map((name) => ({ name })), rows: [{ values: PII_FIELDS.map((f) => ({ stringValue: record[f] })) }] } },
        deidentifyConfig: {
          recordTransformations: {
            fieldTransformations: [
              {
                fields: PII_FIELDS.map((name) => ({ name })),
                primitiveTransformation: {
                  cryptoDeterministicConfig: { cryptoKey: { kmsWrapped: { wrappedKey: await kmsWrappedTokenKey(env), cryptoKeyName: env.GCP_KMS_ROOT_KEY } } }
                }
              }
            ]
          }
        }
      });
      const values = ((raw.item as { table?: { rows?: Array<{ values?: Array<{ stringValue?: string }> }> } })?.table?.rows?.[0]?.values ?? []).map((v) => v.stringValue ?? '');
      if (values.length !== PII_FIELDS.length || values.some((v) => !v)) throw new Error('GCP_DLP_DEIDENTIFY_SHAPE');
      const tokens = {} as Record<PiiField, string>;
      PII_FIELDS.forEach((f, i) => (tokens[f] = toToken(values[i])));
      return { tokens, mode: 'gcp-cloud-dlp' };
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'unknown';
      if (env.DLP_FAIL_CLOSED === 'true') throw new Error(`DLP_DEIDENTIFY_FAIL_CLOSED:${reason}`);
      console.warn('[dlp] content.deidentify failed, using deterministic sandbox:', reason);
      return { tokens: await sandboxTokens(env, record), mode: 'deterministic-sandbox', fallbackReason: reason };
    }
  }
  return { tokens: await sandboxTokens(env, record), mode: 'deterministic-sandbox' };
}

async function sandboxTokens(env: DlpEnv, record: Pick<KycRecordInput, PiiField>): Promise<Record<PiiField, string>> {
  const key = toB64(await tokenKeyBytes(env));
  const tokens = {} as Record<PiiField, string>;
  for (const f of PII_FIELDS) tokens[f] = `tok_${(await hmacSha256Hex(key, `${f}|${record[f]}`)).slice(0, 32)}`;
  return tokens;
}

/** Test hook. */
export function resetDlpCacheForTests(): void {
  wrappedTokenKey = null;
}

/** Module-level span for the service map. */
export function inspectText(...args: Parameters<typeof inspectTextInner>) {
  return withModule('dlp', () => inspectTextInner(...args));
}

/** Module-level span for the service map. */
export function deidentifyPii(...args: Parameters<typeof deidentifyPiiInner>) {
  return withModule('dlp', () => deidentifyPiiInner(...args));
}
