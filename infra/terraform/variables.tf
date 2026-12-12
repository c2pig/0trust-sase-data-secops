variable "cloudflare_account_id" {
  type        = string
  description = "Cloudflare account ID."
}

variable "cloudflare_zone_id" {
  type        = string
  description = "Cloudflare zone ID for 0trust.dev."
}

variable "state_kv_namespace_id" {
  type        = string
  description = "Shared STATE_KV namespace ID."
}

variable "environment" {
  type        = string
  default     = "production"
  description = "Deployment environment."
}

variable "gcp_project_id" {
  type        = string
  description = "GCP project ID."
}

variable "gcp_region" {
  type        = string
  default     = "us-central1"
  description = "GCP region."
}

variable "cloud_run_image" {
  type        = string
  description = "Container image URI for zerotrust-lab-sase-data-secops."
}

variable "firestore_collection" {
  type        = string
  default     = "kv_state"
  description = "Firestore Native collection for session state storage (keys lab:sase-data-secops:<sid>, 1h TTL)."
}

variable "lab_router_secret_id" {
  type        = string
  description = "Secret Manager secret ID for LAB_ROUTER_SECRET."
}

variable "deployer_service_account_email" {
  type        = string
  description = "Deployer service account email (sa-deploy-sase-data-secops)."
}

variable "otlp_endpoint" {
  type        = string
  default     = ""
  description = "Optional OTLP endpoint (Grafana Cloud)."
}

variable "otlp_auth_header_secret_id" {
  type        = string
  default     = ""
  description = "Optional Secret Manager secret ID for OTLP_AUTH_HEADER."
}

variable "tines_webhook_url_secret_id" {
  type        = string
  default     = ""
  description = "Optional Secret Manager secret ID holding the Tines Free story webhook URL. Empty = local SOAR fallback."
}

variable "tines_hmac_secret_id" {
  type        = string
  default     = ""
  description = "Optional Secret Manager secret ID for the HMAC-SHA256 secret shared with the Tines story."
}

variable "sase_tunnel_hmac_key_secret_id" {
  type        = string
  default     = ""
  description = "Secret Manager secret ID for SASE_TUNNEL_HMAC_KEY (create with scripts/set-crypto-keys.sh). Empty keeps the legacy LAB_ROUTER_SECRET fallback."
}

variable "dlp_token_key_seed_secret_id" {
  type        = string
  default     = ""
  description = "Secret Manager secret ID for DLP_TOKEN_KEY_SEED (create with scripts/set-crypto-keys.sh). Empty keeps the legacy LAB_ROUTER_SECRET fallback."
}

variable "crypto_keys_fail_closed" {
  type        = bool
  default     = false
  description = "Set true after both crypto key secrets exist: the runtime then refuses to derive keys from LAB_ROUTER_SECRET."
}
