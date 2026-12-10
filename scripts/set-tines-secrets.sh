#!/usr/bin/env bash
# Stores the Tines Free story webhook URL and the shared HMAC secret in Secret Manager without either value
# appearing in shell history, a file or chat. Run once on the operator's machine, then set the two secret ids in
# the lab's tfvars and apply (the module grants the runtime read access).
#
#   scripts/set-tines-secrets.sh [gcp-project-id]
#
#   tfvars: tines_webhook_url_secret_id = "sds-tines-webhook-url"
#           tines_hmac_secret_id        = "sds-tines-hmac-secret"
# Rollback: set both ids back to "" and apply; the local SOAR fallback takes over.
set -euo pipefail

PROJECT="${1:-$(gcloud config get-value project 2>/dev/null)}"
[ -n "$PROJECT" ] || { echo "usage: $0 <gcp-project-id>" >&2; exit 2; }
URL_SECRET="sds-tines-webhook-url"
HMAC_SECRET="sds-tines-hmac-secret"

read -r -s -p "Tines story webhook URL (hidden): " TINES_URL; echo
case "$TINES_URL" in https://*.tines.com/*|https://*.3b.run/*) ;; *) echo "expected https://<tenant>.tines.com/... or https://<workflow>--<tenant>.3b.run/..." >&2; exit 2;; esac
read -r -s -p "HMAC secret shared with the story (blank = generate one): " HMAC; echo
[ -n "$HMAC" ] || { HMAC="$(openssl rand -hex 32)"; GENERATED=1; }

add() { # name value
  gcloud secrets describe "$1" --project "$PROJECT" >/dev/null 2>&1 \
    || gcloud secrets create "$1" --project "$PROJECT" --replication-policy=automatic --labels=lab=sase-data-secops >/dev/null
  printf '%s' "$2" | gcloud secrets versions add "$1" --project "$PROJECT" --data-file=- >/dev/null
}
add "$URL_SECRET" "$TINES_URL"
add "$HMAC_SECRET" "$HMAC"
if [ "${GENERATED:-}" = 1 ]; then
  echo "Generated an HMAC secret. Read it once to put it in the Tines story's credential:"
  echo "  gcloud secrets versions access latest --secret=$HMAC_SECRET --project $PROJECT"
fi
unset HMAC TINES_URL
echo "Stored ${URL_SECRET} and ${HMAC_SECRET} in ${PROJECT}. Next: set the two tfvars ids and apply."
