import type { BaseCloudRunEnv } from '@c2pig/lab-runtime';
import { ShredSigner } from '../../../services/kms/signer.ts';
import { handleSdsRequest, type SdsRuntimeEnv } from '../../../server/handler.ts';

/**
 * Cloudflare Pages Functions deterministic fallback (used ONLY while CLOUD_RUN_ORIGIN_SASE_DATA_SECOPS is unset
 * in 0trust-lab-router). Cloud KMS and Cloud DLP are exclusive to the Cloud Run origin (keyless SA IAM);
 * this path uses the offline doubles and the local SOAR fallback.
 */
let signer: ShredSigner | null = null;

async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(a)),
    crypto.subtle.digest('SHA-256', enc.encode(b))
  ]);
  const ua = new Uint8Array(ha);
  const ub = new Uint8Array(hb);
  let diff = 0;
  for (let i = 0; i < ua.length; i++) diff |= ua[i]! ^ ub[i]!;
  return diff === 0 && a.length === b.length;
}

export async function onRequest(context: { request: Request; env: BaseCloudRunEnv }): Promise<Response> {
  if (context.env.ENVIRONMENT === 'production' || Boolean(context.env.LAB_ROUTER_SECRET)) {
    const presented = context.request.headers.get('x-lab-router-secret') || '';
    const expected = context.env.LAB_ROUTER_SECRET || '';
    if (!expected || !(await constantTimeEqual(presented, expected))) {
      return Response.json({ error: 'FORBIDDEN_DIRECT_ORIGIN' }, { status: 403 });
    }
  }
  const env = { ...context.env, KMS_SANDBOX_FALLBACK: 'true', DLP_SANDBOX_FALLBACK: 'true', TINES_WEBHOOK_URL: '' } as SdsRuntimeEnv;
  signer ??= new ShredSigner(env);
  return handleSdsRequest(context.request, env, (e) => ({ env: e, signer: signer! }));
}
