provider "cloudflare" {}

provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_region
}

locals {
  shred_signer_key_version_id = "${google_kms_crypto_key.shred_receipt_signer.id}/cryptoKeyVersions/1"
}

# ==============================================================================
# Plane 1 · Static SPA Hosting (Cloudflare Pages)
# Edge Access + 0trust-lab-router (lab.0trust.dev/*) are managed elsewhere and stay untouched.
# ==============================================================================
module "sase_data_secops_pages" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloudflare-pages-lab?ref=v1.1.0"

  cloudflare_account_id = var.cloudflare_account_id
  cloudflare_zone_id    = var.cloudflare_zone_id
  state_kv_namespace_id = var.state_kv_namespace_id
  pages_project_name    = "0trust-sase-data-secops"
  enable_custom_domain  = false

  plain_env_vars = {
    ENVIRONMENT = var.environment
  }

  secret_env_vars = {}
}

# ==============================================================================
# Required APIs (also enabled by the foundation stack; kept here so this stack is self-contained).
# Left enabled on destroy.
# ==============================================================================
resource "google_project_service" "lab_apis" {
  for_each = toset(["cloudkms.googleapis.com", "dlp.googleapis.com"])

  project            = var.gcp_project_id
  service            = each.value
  disable_on_destroy = false
}

# ==============================================================================
# Plane 3 · GCP Cloud KMS BYOK hierarchy (~$0.12/mo for two SOFTWARE keys)
#   key-byok-root            : wraps per-session tenant AES-KW KEKs (AAD-bound) and the DLP token key
#   key-shred-receipt-es256  : signs crypto-shred certificates (ES256)
# Key rings and keys cannot be deleted from GCP once created.
# ==============================================================================
resource "google_kms_key_ring" "sase_data_secops" {
  project  = var.gcp_project_id
  name     = "kr-sase-data-secops"
  location = var.gcp_region

  depends_on = [google_project_service.lab_apis]
}

resource "google_kms_crypto_key" "byok_root" {
  name     = "key-byok-root"
  key_ring = google_kms_key_ring.sase_data_secops.id
  purpose  = "ENCRYPT_DECRYPT"

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "SOFTWARE"
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "sase-data-secops"
  }
}

resource "google_kms_crypto_key" "shred_receipt_signer" {
  name     = "key-shred-receipt-es256"
  key_ring = google_kms_key_ring.sase_data_secops.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = "SOFTWARE"
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "sase-data-secops"
  }
}

# HMAC key: the runtime derives the tunnel HMAC key and the DLP token seed with macSign (pinned version), so neither
# lives in Secret Manager. Key material never leaves KMS.
resource "google_kms_crypto_key" "mac" {
  name     = "key-sase-mac"
  key_ring = google_kms_key_ring.sase_data_secops.id
  purpose  = "MAC"

  version_template {
    algorithm        = "HMAC_SHA256"
    protection_level = "SOFTWARE"
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "sase-data-secops"
  }
}

# ==============================================================================
# Plane 2 · SASE / DLP / BYOK / Sigma / SOAR API (zerotrust-lab-sase-data-secops · min=0)
# Entry service called by 0trust-lab-router (CLOUD_RUN_ORIGIN_SASE_DATA_SECOPS).
# lab_slug "sase-data-secops" -> SA sa-lab-sase-data-secops, Firestore keys lab:sase-data-secops:<sid> (1h TTL).
# ==============================================================================
module "cloud_run_lab" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloud-run-lab?ref=v1.1.0"

  gcp_project_id                 = var.gcp_project_id
  gcp_region                     = var.gcp_region
  lab_slug                       = "sase-data-secops"
  image                          = var.cloud_run_image
  environment                    = var.environment
  firestore_collection           = var.firestore_collection
  lab_router_secret_id           = var.lab_router_secret_id
  deployer_service_account_email = var.deployer_service_account_email

  plain_env_vars = merge(
    {
      GCP_PROJECT_ID           = var.gcp_project_id
      GCP_REGION               = var.gcp_region
      GCP_KMS_ROOT_KEY         = google_kms_crypto_key.byok_root.id
      GCP_KMS_SIGN_KEY_VERSION = local.shred_signer_key_version_id
      GCP_KMS_MAC_KEY_VERSION  = "${google_kms_crypto_key.mac.id}/cryptoKeyVersions/1"
      KMS_SANDBOX_FALLBACK     = "false"
      DLP_SANDBOX_FALLBACK     = "false"
    },
    var.crypto_keys_fail_closed ? { CRYPTO_KEYS_FAIL_CLOSED = "true" } : {},
    var.otlp_endpoint != "" ? { OTLP_ENDPOINT = var.otlp_endpoint } : {}
  )

  secret_env_vars = merge(
    var.otlp_auth_header_secret_id != "" ? { OTLP_AUTH_HEADER = var.otlp_auth_header_secret_id } : {},
    var.tines_webhook_url_secret_id != "" ? { TINES_WEBHOOK_URL = var.tines_webhook_url_secret_id } : {},
    var.tines_hmac_secret_id != "" ? { TINES_HMAC_SECRET = var.tines_hmac_secret_id } : {},
    var.sase_tunnel_hmac_key_secret_id != "" ? { SASE_TUNNEL_HMAC_KEY = var.sase_tunnel_hmac_key_secret_id } : {},
    var.dlp_token_key_seed_secret_id != "" ? { DLP_TOKEN_KEY_SEED = var.dlp_token_key_seed_secret_id } : {}
  )
}

# Keyless (SA IAM) access, scoped to this lab's runtime service account only.
resource "google_kms_crypto_key_iam_member" "runtime_byok_root" {
  crypto_key_id = google_kms_crypto_key.byok_root.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

resource "google_kms_crypto_key_iam_member" "runtime_mac" {
  crypto_key_id = google_kms_crypto_key.mac.id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

resource "google_kms_crypto_key_iam_member" "runtime_shred_signer" {
  crypto_key_id = google_kms_crypto_key.shred_receipt_signer.id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

# Cloud DLP content.inspect / content.deidentify (free tier <= 1 GiB/mo).
resource "google_project_iam_member" "runtime_dlp_user" {
  project = var.gcp_project_id
  role    = "roles/dlp.user"
  member  = "serviceAccount:${module.cloud_run_lab.service_account_email}"

  depends_on = [google_project_service.lab_apis]
}
