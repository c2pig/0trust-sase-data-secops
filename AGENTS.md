# SASE, Data Security & SecOps SOAR (`0trust-sase-data-secops` — `new-lab.0trust.dev/sase-data-secops`)
Local: `docs/ARCHITECTURE.md`, `docs/diagrams/sase_data_secops_architecture.svg` (enforced by `.github/workflows/diagram-check.yml`).
Global sync targets in `c2pig/0trust.dev`: `docs/WORKBENCHES_2_3_4_ARCHITECTURE.md`, `docs/ARCHITECTURE.md`, `docs/diagrams/platform_capability_zoomin.svg` (when `lab.manifest.json`, `/api/sase-data-secops/*` endpoints, `lab:sase-data-secops:` KV prefixes, KMS/DLP IAM, or the Tines webhook boundary change).
Follow `0trust.dev/AGENTS.md` for scoped diagram sync and PR/merge rules.

## Guardrails
- Strict role separation: the right pane (Sec Role Control Plane) has no attack/inject buttons and no `driver.js` tours. Signals come only from the left pane.
- Real Cloud DLP and Cloud KMS run only on Cloud Run (keyless SA IAM). CI, tests and the Pages fallback use the deterministic doubles (`DLP_SANDBOX_FALLBACK=true`, `KMS_SANDBOX_FALLBACK=true`); a production fallback must log a warning.
- Only synthetic identities (`*@fincore.example`) may be sent to Tines. Never forward visitor PII. DLP quotes stay masked.
- SOAR incidents are append-only; never rewrite a contained incident.
- Run `npm test`, `npm run build`, `terraform fmt/validate` locally; deploys run in GitHub Actions.
