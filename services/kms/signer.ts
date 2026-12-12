import { getGcpAccessToken, type GcpAuthEnv, tracedFetch } from '@c2pig/lab-runtime';
import { copyBytes, fromB64, sha256Hex, toB64, toB64Url, utf8 } from '../shared/crypto.ts';

export interface KmsEnv extends GcpAuthEnv {
  /** projects/../cryptoKeys/key-byok-root (GOOGLE_SYMMETRIC_ENCRYPTION) that wraps tenant KEKs. */
  GCP_KMS_ROOT_KEY?: string;
  /** projects/../cryptoKeys/key-shred-receipt-es256/cryptoKeyVersions/1 (EC_SIGN_P256_SHA256). */
  GCP_KMS_SIGN_KEY_VERSION?: string;
  /** "true" forces the deterministic local doubles (offline / CI / Pages fallback). */
  KMS_SANDBOX_FALLBACK?: string;
  /** "true" fails closed instead of falling back to ephemeral/sandbox keys on KMS errors. */
  KMS_FAIL_CLOSED?: string;
}

const ISSUER = 'https://kms.sase-data-secops.0trust.dev';
export type SignerMode = 'gcp-cloud-kms' | 'ephemeral-p256-sandbox';

/** ASN.1 DER ECDSA signature (Cloud KMS) -> IEEE P1363 r||s (JWS ES256). */
export function derToP1363(der: Uint8Array): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30) throw new Error('INVALID_DER_SIGNATURE');
  let off = 2;
  if (der[1] & 0x80) off = 2 + (der[1] & 0x7f);
  if (der[off] !== 0x02) throw new Error('INVALID_DER_R_TAG');
  const rLen = der[off + 1];
  const r = der.slice(off + 2, off + 2 + rLen);
  off = off + 2 + rLen;
  if (der[off] !== 0x02) throw new Error('INVALID_DER_S_TAG');
  const s = der.slice(off + 2, off + 2 + der[off + 1]);
  const out = new Uint8Array(64);
  const rt = r.length > 32 ? r.slice(r.length - 32) : r;
  const st = s.length > 32 ? s.slice(s.length - 32) : s;
  out.set(rt, 32 - rt.length);
  out.set(st, 64 - st.length);
  return out;
}

function pemToSpki(pem: string): Uint8Array<ArrayBuffer> {
  return fromB64(pem.replace(/-----(BEGIN|END) PUBLIC KEY-----/g, '').replace(/\s+/g, ''));
}

/**
 * ECDSA P-256 signer for crypto-shred certificates. Cloud KMS asymmetricSign when GCP_KMS_SIGN_KEY_VERSION is set
 * and KMS_SANDBOX_FALLBACK != "true"; otherwise an ephemeral in-process P-256 key (logged as a warning in production).
 */
export class ShredSigner {
  private mode: SignerMode = 'ephemeral-p256-sandbox';
  private kid = 'p256-sandbox';
  private verifyKey: CryptoKey | null = null;
  private privateKey: CryptoKey | null = null;
  private init: Promise<void> | null = null;
  private readonly env: KmsEnv;

  constructor(env: KmsEnv = {}) {
    this.env = env;
  }

  private ensure(): Promise<void> {
    if (!this.init) {
      this.init = this.initialize().catch((err) => {
        this.init = null;
        throw err;
      });
    }
    return this.init;
  }

  private async initialize(): Promise<void> {
    const keyVersion = this.env.GCP_KMS_SIGN_KEY_VERSION?.trim();
    if (keyVersion && this.env.KMS_SANDBOX_FALLBACK !== 'true') {
      let initError = 'GCP_KMS_NO_TOKEN';
      try {
        const token = await getGcpAccessToken(this.env);
        if (token) {
          const res = await tracedFetch('kms', `https://cloudkms.googleapis.com/v1/${keyVersion}/publicKey`, {
            headers: { Authorization: `Bearer ${token}` },
            signal: AbortSignal.timeout(4000)
          });
          if (res.ok) {
            const body = (await res.json()) as { pem?: string };
            if (body.pem) {
              this.verifyKey = await crypto.subtle.importKey('spki', pemToSpki(body.pem), { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
              this.mode = 'gcp-cloud-kms';
              this.kid = keyVersion.split('/').slice(-4).join(':');
              return;
            }
            initError = 'GCP_KMS_MISSING_PEM';
          } else {
            initError = `GCP_KMS_HTTP_${res.status}`;
          }
        }
      } catch (err) {
        initError = err instanceof Error ? err.message : 'unknown';
        console.warn('[shred-signer] Cloud KMS init failed:', initError);
      }
      if (this.env.KMS_FAIL_CLOSED === 'true') {
        throw new Error(`KMS_INIT_FAILED:sase-data-secops:${initError}`);
      }
      console.warn('[shred-signer] GCP_KMS_SIGN_KEY_VERSION is set but signer fell back to ephemeral-p256-sandbox');
    }
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    this.privateKey = pair.privateKey;
    this.verifyKey = pair.publicKey;
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
    this.kid = `p256-sandbox-${(await sha256Hex(spki)).slice(0, 12)}`;
  }

  async getMode(): Promise<SignerMode> {
    await this.ensure();
    return this.mode;
  }

  private async signRaw(input: Uint8Array): Promise<Uint8Array> {
    if (this.mode === 'gcp-cloud-kms') {
      const token = await getGcpAccessToken(this.env);
      if (!token) throw new Error('GCP_KMS_NO_TOKEN');
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', copyBytes(input)));
      const res = await tracedFetch('kms', `https://cloudkms.googleapis.com/v1/${this.env.GCP_KMS_SIGN_KEY_VERSION}:asymmetricSign`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ digest: { sha256: toB64(digest) } }),
        signal: AbortSignal.timeout(4000)
      });
      const data = (await res.json()) as { signature?: string };
      if (!res.ok || !data.signature) throw new Error('GCP_KMS_ASYMMETRIC_SIGN_FAILED');
      return derToP1363(fromB64(data.signature));
    }
    return new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, this.privateKey!, copyBytes(input)));
  }

  async sign(typ: string, claims: Record<string, unknown>): Promise<{ jws: string; kid: string; signer: SignerMode }> {
    await this.ensure();
    const enc = (o: unknown) => toB64Url(utf8(JSON.stringify(o)));
    const signingInput = `${enc({ alg: 'ES256', typ, kid: this.kid })}.${enc({ iss: ISSUER, iat: Math.floor(Date.now() / 1000), ...claims })}`;
    const sig = await this.signRaw(utf8(signingInput));
    return { jws: `${signingInput}.${toB64Url(sig)}`, kid: this.kid, signer: this.mode };
  }

  async verify(jws: string): Promise<{ valid: boolean; claims?: Record<string, unknown> }> {
    await this.ensure();
    const parts = jws.split('.');
    if (parts.length !== 3) return { valid: false };
    try {
      const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, this.verifyKey!, fromB64(parts[2]), utf8(`${parts[0]}.${parts[1]}`));
      if (!ok) return { valid: false };
      return { valid: true, claims: JSON.parse(new TextDecoder().decode(fromB64(parts[1]))) };
    } catch {
      return { valid: false };
    }
  }
}
