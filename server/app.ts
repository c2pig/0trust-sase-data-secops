import { createBaseLabApp, verifyRouterSecret, type StateStore } from '@c2pig/lab-runtime';
import { API_PREFIX } from '../src/contracts/sdsContract.ts';
import { ShredSigner } from '../services/kms/signer.ts';
import { handleSdsRequest, type SdsRuntimeEnv } from './handler.ts';

export { verifyRouterSecret };
export type CloudRunEnv = SdsRuntimeEnv;

const runtimeExtras = (): Partial<CloudRunEnv> => ({
  GCP_PROJECT_ID: process.env.GCP_PROJECT_ID,
  GCP_KMS_ROOT_KEY: process.env.GCP_KMS_ROOT_KEY,
  GCP_KMS_SIGN_KEY_VERSION: process.env.GCP_KMS_SIGN_KEY_VERSION,
  GCP_KMS_MAC_KEY_VERSION: process.env.GCP_KMS_MAC_KEY_VERSION,
  KMS_SANDBOX_FALLBACK: process.env.KMS_SANDBOX_FALLBACK,
  KMS_FAIL_CLOSED: process.env.KMS_FAIL_CLOSED,
  DLP_SANDBOX_FALLBACK: process.env.DLP_SANDBOX_FALLBACK,
  DLP_FAIL_CLOSED: process.env.DLP_FAIL_CLOSED,
  DLP_TOKEN_KEY_SEED: process.env.DLP_TOKEN_KEY_SEED,
  SASE_TUNNEL_HMAC_KEY: process.env.SASE_TUNNEL_HMAC_KEY,
  CRYPTO_KEYS_FAIL_CLOSED: process.env.CRYPTO_KEYS_FAIL_CLOSED,
  TINES_WEBHOOK_URL: process.env.TINES_WEBHOOK_URL,
  TINES_HMAC_SECRET: process.env.TINES_HMAC_SECRET
});

export function createCloudRunApp(options?: { env?: CloudRunEnv; kv?: StateStore; fetchImpl?: typeof fetch }) {
  const signerEnv = options?.env ?? (runtimeExtras() as CloudRunEnv);
  // One shred-certificate signer per instance (Cloud KMS EC_SIGN_P256_SHA256 or the offline P-256 double).
  const signer = new ShredSigner(signerEnv);
  if (!options?.env && process.env.GCP_KMS_SIGN_KEY_VERSION) {
    void signer.getMode().then((m) => console.log(`[sase-data-secops] shred signer mode: ${m}`));
  }

  return createBaseLabApp<CloudRunEnv>({
    labSlug: 'sase-data-secops',
    env: options?.env,
    kv: options?.kv,
    extraEnv: runtimeExtras(),
    registerRoutes(app, wrap) {
      const handler = wrap(({ request, env }) => handleSdsRequest(request, env, (e) => ({ env: e, signer, fetchImpl: options?.fetchImpl })));
      app.all(`${API_PREFIX}/*`, handler);
    }
  });
}
