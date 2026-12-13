output "pages_project_name" {
  value = module.sase_data_secops_pages.pages_project_name
}

output "cloud_run_service_url" {
  value       = module.cloud_run_lab.service_uri
  description = "Set as CLOUD_RUN_ORIGIN_SASE_DATA_SECOPS in 0trust-lab-router after the first deploy."
}

output "kms_byok_root_key_id" {
  value       = module.kms_signer.key_ids["byok_root"]
  description = "Cloud KMS root key that wraps tenant KEKs and the DLP token key."
}

output "kms_shred_signer_key_version" {
  value       = local.shred_signer_key_version_id
  description = "Cloud KMS EC_SIGN_P256_SHA256 key version that signs crypto-shred certificates."
}
