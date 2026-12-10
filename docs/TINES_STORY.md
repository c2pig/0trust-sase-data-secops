# Tines Free story for SOAR containment

The lab POSTs a JSON `StoryPayload` (`services/soar/tines.ts`) to the story's webhook, signed with
`x-0trust-signature: sha256=<hex HMAC-SHA256 of the raw body>`. Any failure, a URL outside `*.tines.com` / `*.3b.run` or a 4 s timeout falls back to the local playbook.
A Tines 3B workflow works too: verify and sign with two "3B secrets service" HMAC connectors.

## Build the story (Tines Free)
1. Webhook action: path secret = the URL stored by `scripts/set-tines-secrets.sh`. Add a credential `0trust_hmac` with the same HMAC secret.
2. Trigger action: reject the run unless `x-0trust-signature` equals `"sha256=" + HMAC_SHA256(body, 0trust_hmac)` (formula `HMAC_SHA256`).
3. Event transform: split `actions` into `CAEP_SESSION_REVOKE` and `WAF_ASN_BLOCK` items (log-only; no real Okta or Cloudflare writes).
4. Webhook response: JSON `{ "story_run_guid": "<story run id>" }` with header `x-tines-signature: sha256=<HMAC of the response body>` so the lab can mark `callbackVerified`.
Only synthetic `*@fincore.example` identities are ever sent.

## Turn it on / off
`scripts/set-tines-secrets.sh`, then set `tines_webhook_url_secret_id` and `tines_hmac_secret_id` in the lab tfvars and apply.
Verify: `POST /soar/run` returns mode `tines-live` instead of `local-soar-fallback`. Roll back by setting both ids to `""`.
