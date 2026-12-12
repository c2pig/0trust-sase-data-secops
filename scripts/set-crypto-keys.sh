#!/usr/bin/env bash
# Generates the two dedicated crypto secrets for this workbench in Secret Manager without either value appearing
# in shell history, a file or chat. Run once on the operator's machine, then set the tfvars ids and apply.
#
#   scripts/set-crypto-keys.sh [gcp-project-id]
#
#   tfvars: sase_tunnel_hmac_key_secret_id = "sds-sase-tunnel-hmac-key"
#           dlp_token_key_seed_secret_id   = "sds-dlp-token-key-seed"
#   Later, once the runtime has restarted with both: crypto_keys_fail_closed = true
# Rollback: set both ids back to "" and apply; the legacy LAB_ROUTER_SECRET fallback takes over.
# Rotate: run again (adds a version, the runtime reads `latest` on its next start), then disable the old version.
set -euo pipefail

PROJECT="${1:-$(gcloud config get-value project 2>/dev/null)}"
[ -n "$PROJECT" ] || { echo "usage: $0 <gcp-project-id>" >&2; exit 2; }

add() { # name
  gcloud secrets describe "$1" --project "$PROJECT" >/dev/null 2>&1 \
    || gcloud secrets create "$1" --project "$PROJECT" --replication-policy=automatic \
         --labels=lab=sase-data-secops,owner=sase-data-secops,scope=lab,source=script >/dev/null
  openssl rand -hex 32 | tr -d '\n' | gcloud secrets versions add "$1" --project "$PROJECT" --data-file=- >/dev/null
}
add sds-sase-tunnel-hmac-key
add sds-dlp-token-key-seed
echo "Stored sds-sase-tunnel-hmac-key and sds-dlp-token-key-seed in ${PROJECT}. Next: set the tfvars ids and apply."
