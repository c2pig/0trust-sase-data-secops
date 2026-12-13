import type { BaseCloudRunEnv } from '@c2pig/lab-runtime';
import { verifyRouterAuth } from '@c2pig/lab-runtime/routerToken';
import { ShredSigner } from '../../../services/kms/signer.ts';
import { handleSdsRequest, type SdsRuntimeEnv } from '../../../server/handler.ts';

/**
 * Cloudflare Pages Functions deterministic fallback (used ONLY while CLOUD_RUN_ORIGIN_SASE_DATA_SECOPS is unset
 * in 0trust-lab-router). Cloud KMS and Cloud DLP are exclusive to the Cloud Run origin (keyless SA IAM);
 * this path uses the offline doubles and the local SOAR fallback.
 */
let signer: ShredSigner | null = null;

export async function onRequest(context: { request: Request; env: BaseCloudRunEnv }): Promise<Response> {
  if (context.env.ENVIRONMENT === 'production' || Boolean(context.env.LAB_ROUTER_SECRET) || Boolean(context.env.ROUTER_JWKS_URL)) {
    const auth = await verifyRouterAuth({
      headers: context.request.headers,
      labSlug: 'sase-data-secops',
      expectedSecret: context.env.LAB_ROUTER_SECRET,
      jwksUrl: context.env.ROUTER_JWKS_URL,
      expectedIssuer: context.env.ROUTER_TOKEN_ISSUER
    });
    if (!auth.ok) {
      return Response.json({ error: 'FORBIDDEN_DIRECT_ORIGIN' }, { status: 403 });
    }
  }
  const env = { ...context.env, KMS_SANDBOX_FALLBACK: 'true', DLP_SANDBOX_FALLBACK: 'true', TINES_WEBHOOK_URL: '' } as SdsRuntimeEnv;
  signer ??= new ShredSigner(env);
  return handleSdsRequest(context.request, env, (e) => ({ env: e, signer: signer! }));
}
