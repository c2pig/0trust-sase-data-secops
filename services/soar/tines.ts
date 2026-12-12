import { peerFetch, withModule } from '@c2pig/lab-runtime';
import type { SoarMode } from '../../src/contracts/sdsContract.ts';
import { hmacSha256Hex, safeEqual } from '../shared/crypto.ts';

export interface SoarEnv {
  /** Tines Free story webhook URL (secret). Unset = local SOAR fallback. */
  TINES_WEBHOOK_URL?: string;
  /** Shared HMAC-SHA256 secret for the outbound request signature and the story's signed response/callback. */
  TINES_HMAC_SECRET?: string;
}

export const TINES_TIMEOUT_MS = 4000;

export interface TinesDispatch {
  mode: SoarMode;
  storyRunGuid: string;
  callbackVerified: boolean;
  fallbackReason?: string;
  httpStatus?: number;
}

export interface StoryPayload {
  incident_id: string;
  alert_id: string;
  rule: string;
  /** Synthetic identity only; never visitor PII. */
  user: string;
  actions: Array<{ name: string; target: string }>;
  session_ref: string;
}

export async function signBody(secret: string, body: string): Promise<string> {
  return `sha256=${await hmacSha256Hex(secret, body)}`;
}

export async function verifySignature(secret: string | undefined, body: string, header: string | null): Promise<boolean> {
  if (!secret || !header) return false;
  return safeEqual(header.trim(), await signBody(secret, body));
}

const localGuid = () => `local-${crypto.randomUUID()}`;

/**
 * Fire the Tines story webhook (HMAC-signed, 4s timeout). The story's response may carry a signed
 * story_run_guid (header x-tines-signature over the raw response body). Any failure -> local fallback;
 * containment is enforced locally either way, so the lab never depends on Tines being up.
 */
async function dispatchTinesStoryInner(env: SoarEnv, payload: StoryPayload, fetchImpl: typeof fetch = peerFetch('tines')): Promise<TinesDispatch> {
  const url = env.TINES_WEBHOOK_URL?.trim();
  if (!url) return { mode: 'local-soar-fallback', storyRunGuid: localGuid(), callbackVerified: false, fallbackReason: 'TINES_WEBHOOK_URL_UNSET' };
  if (!/^https:\/\/[a-z0-9-]+\.(tines\.com|3b\.run)\//i.test(url)) {
    return { mode: 'local-soar-fallback', storyRunGuid: localGuid(), callbackVerified: false, fallbackReason: 'TINES_WEBHOOK_URL_NOT_TINES' };
  }
  const body = JSON.stringify(payload);
  try {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (env.TINES_HMAC_SECRET) headers['x-0trust-signature'] = await signBody(env.TINES_HMAC_SECRET, body);
    const res = await fetchImpl(url, { method: 'POST', headers, body, signal: AbortSignal.timeout(TINES_TIMEOUT_MS) });
    const text = await res.text();
    if (!res.ok) return { mode: 'local-soar-fallback', storyRunGuid: localGuid(), callbackVerified: false, fallbackReason: `TINES_HTTP_${res.status}`, httpStatus: res.status };
    let guid: string | undefined;
    try {
      const parsed = JSON.parse(text) as { story_run_guid?: string };
      guid = typeof parsed.story_run_guid === 'string' ? parsed.story_run_guid.slice(0, 80) : undefined;
    } catch {
      /* Tines default webhook response is not JSON */
    }
    const callbackVerified = await verifySignature(env.TINES_HMAC_SECRET, text, res.headers.get('x-tines-signature'));
    return { mode: 'tines-live', storyRunGuid: guid ?? `tines-${crypto.randomUUID()}`, callbackVerified, httpStatus: res.status };
  } catch (err) {
    const name = err instanceof Error ? err.name : '';
    return { mode: 'local-soar-fallback', storyRunGuid: localGuid(), callbackVerified: false, fallbackReason: name === 'TimeoutError' ? 'TINES_TIMEOUT_4S' : 'TINES_UNREACHABLE' };
  }
}

/** Module-level span for the service map. */
export function dispatchTinesStory(...args: Parameters<typeof dispatchTinesStoryInner>) {
  return withModule('soar', () => dispatchTinesStoryInner(...args));
}
