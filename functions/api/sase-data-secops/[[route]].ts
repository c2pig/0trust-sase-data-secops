import type { BaseCloudRunEnv } from '@c2pig/lab-runtime';
import { ShredSigner } from '../../../services/kms/signer.ts';
import { handleSdsRequest, type SdsRuntimeEnv } from '../../../server/handler.ts';

/**
 * Cloudflare Pages Functions deterministic fallback (used ONLY while CLOUD_RUN_ORIGIN_SASE_DATA_SECOPS is unset
 * in 0trust-lab-router). Cloud KMS and Cloud DLP are exclusive to the Cloud Run origin (keyless SA IAM);
 * this path uses the offline doubles and the local SOAR fallback.
 */
let signer: ShredSigner | null = null;

export async function onRequest(context: { request: Request; env: BaseCloudRunEnv }): Promise<Response> {
  const env = { ...context.env, KMS_SANDBOX_FALLBACK: 'true', DLP_SANDBOX_FALLBACK: 'true', TINES_WEBHOOK_URL: '' } as SdsRuntimeEnv;
  signer ??= new ShredSigner(env);
  return handleSdsRequest(context.request, env, (e) => ({ env: e, signer: signer! }));
}
