import { getGcpAccessToken, tracedFetch, withModule } from '@c2pig/lab-runtime';
import {
  TENANTS,
  type EncryptedRecord,
  type KeyScope,
  type KmsMode,
  type TenantId,
  type TenantKeyState,
  type TenantReadResult,
  type VaultState,
  type WrappedKek
} from '../../src/contracts/sdsContract.ts';
import { fromB64, fromUtf8, hkdfBytes, toB64, utf8 } from '../shared/crypto.ts';
import type { KmsEnv } from './signer.ts';

/**
 * Per-tenant BYOK envelope engine.
 *   record --AES-GCM-256 (DEK)--> ciphertext
 *   DEK    --AES-KW-256 (tenant KEK)--> wrappedDek
 *   KEK    --Cloud KMS key-byok-root (encrypt, AAD = session|kek)--> wrappedKek   (sandbox: HKDF-derived AES-KW root)
 * Crypto-shredding destroys the wrapped KEK: every DEK under it becomes undecryptable (410).
 */

export const SEED_RECORDS: Record<TenantId, Array<{ recordId: string; body: string }>> = {
  'tenant-apac-01': [
    { recordId: 'apac-cust-0001', body: 'Lim Wei Ling · SG ledger 0001 · balance SGD 48,210.55' },
    { recordId: 'apac-cust-0002', body: 'Arjun Nair · SG ledger 0002 · balance SGD 9,870.00' }
  ],
  'tenant-emea-99': [
    { recordId: 'emea-cust-0001', body: 'Lena Fischer · DE ledger 0001 · balance EUR 12,400.10' },
    { recordId: 'emea-cust-0002', body: 'Omar Haddad · DE ledger 0002 · balance EUR 3,050.00' }
  ],
  'tenant-amer-42': [
    { recordId: 'amer-cust-0001', body: 'Maria Lopez · US ledger 0001 · balance USD 77,003.21' },
    { recordId: 'amer-cust-0002', body: 'James Carter · US ledger 0002 · balance USD 1,240.90' }
  ]
};

const aad = (sessionId: string, kekId: string) => utf8(`${sessionId}|${kekId}`);

async function sandboxRoot(sessionId: string): Promise<CryptoKey> {
  const raw = await hkdfBytes('0trust-sds-sandbox-root-v1', sessionId, 'byok-root-aes-kw');
  return crypto.subtle.importKey('raw', raw, 'AES-KW', false, ['wrapKey', 'unwrapKey']);
}

async function kmsCall(env: KmsEnv, op: 'encrypt' | 'decrypt', body: Record<string, string>): Promise<Record<string, string>> {
  const token = await getGcpAccessToken(env);
  if (!token) throw new Error('GCP_KMS_NO_TOKEN');
  const res = await tracedFetch('kms', `https://cloudkms.googleapis.com/v1/${env.GCP_KMS_ROOT_KEY}:${op}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(4000)
  });
  if (!res.ok) throw new Error(`GCP_KMS_${op.toUpperCase()}_HTTP_${res.status}`);
  return (await res.json()) as Record<string, string>;
}

export function useRealKms(env: KmsEnv): boolean {
  return Boolean(env.GCP_KMS_ROOT_KEY?.trim()) && env.KMS_SANDBOX_FALLBACK !== 'true';
}

async function wrapKek(env: KmsEnv, sessionId: string, kekId: string, kek: CryptoKey): Promise<{ wrappedKeyB64: string; rootMode: KmsMode }> {
  if (useRealKms(env)) {
    try {
      const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kek));
      const out = await kmsCall(env, 'encrypt', { plaintext: toB64(raw), additionalAuthenticatedData: toB64(aad(sessionId, kekId)) });
      if (out.ciphertext) return { wrappedKeyB64: out.ciphertext, rootMode: 'gcp-cloud-kms' };
      if (env.KMS_FAIL_CLOSED === 'true') throw new Error('GCP_KMS_EMPTY_CIPHERTEXT');
    } catch (err) {
      if (env.KMS_FAIL_CLOSED === 'true') throw err;
      console.warn('[byok-vault] Cloud KMS encrypt failed, wrapping KEK with sandbox root:', err instanceof Error ? err.message : 'unknown');
    }
  }
  const wrapped = await crypto.subtle.wrapKey('raw', kek, await sandboxRoot(sessionId), 'AES-KW');
  return { wrappedKeyB64: toB64(new Uint8Array(wrapped)), rootMode: 'sandbox-aes-kw' };
}

async function unwrapKek(env: KmsEnv, sessionId: string, k: WrappedKek): Promise<CryptoKey> {
  if (!k.wrappedKeyB64) throw new Error('KEK_DESTROYED');
  if (k.rootMode === 'gcp-cloud-kms') {
    const out = await kmsCall(env, 'decrypt', { ciphertext: k.wrappedKeyB64, additionalAuthenticatedData: toB64(aad(sessionId, k.kekId)) });
    return crypto.subtle.importKey('raw', fromB64(out.plaintext), 'AES-KW', false, ['wrapKey', 'unwrapKey']);
  }
  return crypto.subtle.unwrapKey('raw', fromB64(k.wrappedKeyB64), await sandboxRoot(sessionId), 'AES-KW', 'AES-KW', false, ['wrapKey', 'unwrapKey']);
}

async function sealRecord(tenantId: TenantId, recordId: string, body: string, kekId: string, kek: CryptoKey): Promise<EncryptedRecord> {
  const dek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(`${tenantId}|${recordId}`) }, dek, utf8(body));
  const wrappedDek = await crypto.subtle.wrapKey('raw', dek, kek, 'AES-KW');
  return { tenantId, recordId, kekId, wrappedDekB64: toB64(new Uint8Array(wrappedDek)), ivB64: toB64(iv), ciphertextB64: toB64(new Uint8Array(ct)) };
}

/** Provision a fresh vault: one shared platform KEK (broken default) or one KEK per tenant (BYOK isolation). */
async function provisionVaultInner(env: KmsEnv, sessionId: string, keyScope: KeyScope, generation: number): Promise<VaultState> {
  const keks: WrappedKek[] = [];
  const kekById = new Map<string, CryptoKey>();
  const kekFor = (t: TenantId) => (keyScope === 'shared-platform-kek' ? `kek-platform-shared-g${generation}` : `kek-${t}-g${generation}`);

  for (const t of TENANTS) {
    const kekId = kekFor(t);
    if (kekById.has(kekId)) continue;
    const kek = (await crypto.subtle.generateKey({ name: 'AES-KW', length: 256 }, true, ['wrapKey', 'unwrapKey'])) as CryptoKey;
    kekById.set(kekId, kek);
    const w = await wrapKek(env, sessionId, kekId, kek);
    keks.push({ kekId, wrappedKeyB64: w.wrappedKeyB64, rootMode: w.rootMode, status: 'ENABLED' });
  }

  const tenants = {} as Record<TenantId, TenantKeyState>;
  const records: EncryptedRecord[] = [];
  for (const t of TENANTS) {
    const kekId = kekFor(t);
    tenants[t] = { tenantId: t, kekId, status: 'ENABLED' };
    for (const r of SEED_RECORDS[t]) records.push(await sealRecord(t, r.recordId, r.body, kekId, kekById.get(kekId)!));
  }
  return { keyScope, generation, keks, tenants, records };
}

/** Crypto-shred: erase the wrapped KEK. Returns every tenant whose data was under that KEK (blast radius). */
export function shredTenantKek(vault: VaultState, tenantId: TenantId): { kekId: string; affected: TenantId[] } {
  const kekId = vault.tenants[tenantId].kekId;
  const now = new Date().toISOString();
  for (const k of vault.keks) {
    if (k.kekId === kekId) {
      k.wrappedKeyB64 = null;
      k.status = 'DESTROYED';
    }
  }
  const affected = TENANTS.filter((t) => vault.tenants[t].kekId === kekId);
  for (const t of affected) vault.tenants[t] = { ...vault.tenants[t], status: 'DESTROYED', destroyedAt: now };
  return { kekId, affected };
}

/** Decrypt every record for one tenant. 410 when its KEK has been destroyed. */
async function readTenantInner(env: KmsEnv, sessionId: string, vault: VaultState, tenantId: TenantId): Promise<TenantReadResult> {
  const ks = vault.tenants[tenantId];
  const kekRec = vault.keks.find((k) => k.kekId === ks.kekId);
  if (!kekRec || kekRec.status === 'DESTROYED' || !kekRec.wrappedKeyB64) {
    return { tenantId, httpStatus: 410, outcomeCode: 'CRYPTO_SHREDDED_KEY_REVOKED', plaintextPreview: null };
  }
  try {
    const kek = await unwrapKek(env, sessionId, kekRec);
    const out: string[] = [];
    for (const r of vault.records.filter((x) => x.tenantId === tenantId)) {
      const dek = await crypto.subtle.unwrapKey('raw', fromB64(r.wrappedDekB64), kek, 'AES-KW', 'AES-GCM', false, ['decrypt']);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(r.ivB64), additionalData: utf8(`${r.tenantId}|${r.recordId}`) }, dek, fromB64(r.ciphertextB64));
      out.push(fromUtf8(new Uint8Array(pt)));
    }
    return { tenantId, httpStatus: 200, outcomeCode: 'DECRYPT_OK', plaintextPreview: out.join(' | ') };
  } catch (err) {
    console.warn('[byok-vault] decrypt failed:', err instanceof Error ? err.message : 'unknown');
    return { tenantId, httpStatus: 502, outcomeCode: 'KMS_UNWRAP_FAILED', plaintextPreview: null };
  }
}

/** Module-level span for the service map. */
export function provisionVault(...args: Parameters<typeof provisionVaultInner>) {
  return withModule('kms-vault', () => provisionVaultInner(...args));
}

/** Module-level span for the service map. */
export function readTenant(...args: Parameters<typeof readTenantInner>) {
  return withModule('kms-vault', () => readTenantInner(...args));
}
