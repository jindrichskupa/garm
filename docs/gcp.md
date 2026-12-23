# GCP Setup & Usage

`garm` mints short-lived Google Cloud OAuth2 access tokens on the host via `gcloud auth print-access-token` and exposes them inside `garm run` through an isolated `CLOUDSDK_CONFIG` and a per-session loopback GCE metadata shim (`GCE_METADATA_HOST` / `GCE_METADATA_ROOT`).

Agents never see `~/.config/gcloud`, yet **`gcloud`**, **Terraform (`provider "google"` + `backend "gcs"`)**, and Google Cloud SDKs authenticate and auto-refresh seamlessly.

---

## 1. Host Prerequisites

Authenticate `gcloud` on the host (outside any agent sandbox):

```bash
gcloud auth login
```

### Recommended: Service Account Impersonation

Instead of handing agents tokens with your full human identity, create a least-privilege service account (e.g. `agent-ro@my-project.iam.gserviceaccount.com`) and grant your host account permission to impersonate it:

```bash
gcloud iam service-accounts add-iam-policy-binding \
  agent-ro@my-project.iam.gserviceaccount.com \
  --member="user:you@example.com" \
  --role="roles/iam.serviceAccountTokenCreator"
```

Verify impersonation works on the host:

```bash
gcloud auth print-access-token \
  --impersonate-service-account=agent-ro@my-project.iam.gserviceaccount.com
```

---

## 2. Configuration (`~/.config/garm/config.yaml`)

```yaml
gcp:
  # Optional overrides:
  # gcloud_bin: "gcloud"
  # gcloud_config_dir: "~/.config/gcloud"

  # Global hard guards: garm refuses to mint tokens matching these glob patterns.
  deny_projects:
    - "*-prod-root"
    - "org-billing-*"
  deny_service_accounts:
    - "*owner@*"
    - "*admin@*"

  profiles:
    dev:
      project: "acme-dev-123"
      impersonate_service_account: "agent-ro@acme-dev-123.iam.gserviceaccount.com"
      max_ttl: "2h"

    prod:
      project: "acme-prod-456"
      account: "you@example.com"   # optional: pick a specific host gcloud account
      impersonate_service_account: "agent-ro@acme-prod-456.iam.gserviceaccount.com"
      scopes:
        - "https://www.googleapis.com/auth/cloud-platform.read-only"
      lifetime: "15m"              # requested impersonated token lifetime
      policy: "ask"                # always require JIT approval
      max_ttl: "30m"
```

### GCP Profile Reference

| Field | Description |
| --- | --- |
| `project` | GCP project ID (`CLOUDSDK_CORE_PROJECT` and `GOOGLE_CLOUD_PROJECT` inside `garm run`, plus metadata server `project-id`). |
| `account` | Optional host `gcloud` account email (`--account` passed to `gcloud auth print-access-token`). Useful when you are logged into multiple Google accounts on the host. |
| `impersonate_service_account` | Recommended. Passed as `--impersonate-service-account` to mint a narrower SA token. |
| `scopes` | Optional OAuth2 scopes list (passed as `--scopes` when impersonating). |
| `lifetime` | Optional token lifetime for impersonated tokens (e.g. `15m`, `1h`; default `1h`). |
| `policy` | Optional policy floor: `deny`, `ask`, or `allow`. |
| `max_ttl` | Hard upper bound for session grants (e.g. `30m`, `2h`). |

*(At least one of `project`, `account`, or `impersonate_service_account` must be set per profile.)*

---

## 3. How `garm run` Wires GCP Tools

When at least one GCP profile is configured in `garmd`, `garm run` automatically:

1. Strips all host `GOOGLE_*`, `CLOUDSDK_*`, and `GCE_METADATA_*` environment variables.
2. Creates a temporary `0700` `CLOUDSDK_CONFIG` directory containing **zero credentials** (only `core/project` and `core/account` metadata).
3. Starts an ephemeral per-session loopback GCE metadata server (`127.0.0.1:<ephemeral-port>`) and exports:
   - `GCE_METADATA_HOST=127.0.0.1:<port>`
   - `GCE_METADATA_ROOT=127.0.0.1:<port>`
   - `GCE_METADATA_IP=127.0.0.1:<port>`
   - `CLOUDSDK_CORE_PROJECT=<project>` and `GOOGLE_CLOUD_PROJECT=<project>` (when a default GCP profile is selected)
4. Proxies metadata token requests (`/computeMetadata/v1/instance/service-accounts/default/token`) to `garmd` over `agent.sock` authenticated by `GARM_TOKEN`.
5. Cleans up the temporary directory and shuts down the loopback shim on exit.

### Why This Works Automatically
- **`gcloud`** detects `GCE_METADATA_HOST` and authenticates against the metadata server with no local credential files.
- **Terraform (`provider "google"` & `backend "gcs"`)** uses Google Application Default Credentials (ADC), which falls back to `GCE_METADATA_HOST` when `GOOGLE_APPLICATION_CREDENTIALS` and host ADC files are absent — both plan/apply and remote GCS state work out of the box.
- **Google Cloud SDKs** (Go, Python, Node.js, Java) follow the same ADC chain and automatically refresh short-lived tokens through the shim.

---

## 4. Usage Examples

```bash
# Run gcloud against a single GCP profile
garm run --allow gcp:dev --gcp-profile dev -- gcloud storage ls

# Run Terraform (google provider + GCS remote state)
garm run --allow gcp:dev --gcp-profile dev -- terraform plan

# JIT approval on prod
garm run --ask gcp:prod --gcp-profile prod -- terraform plan

# Fetch raw OAuth2 access token explicitly (e.g. for curl or custom scripts)
garm run --allow gcp:dev -- sh -c 'TOKEN=$(garm cred gcp dev --raw) && curl -H "Authorization: Bearer $TOKEN" ...'
```

### Automatic Per-Repo Rules

```yaml
rules:
  - match: "~/Src/acme-infra/**"
    gcp:
      default_profile: "dev"
      allow: ["dev"]
      ask: ["prod"]
```

---

## 5. Troubleshooting

- **`gcloud` fails with `Reauthentication required` or `invalid_grant`:** Your host `gcloud` login expired. Run `gcloud auth login` on the host (outside `garm run`).
- **`PERMISSION_DENIED` on impersonation:** Verify your host user has `roles/iam.serviceAccountTokenCreator` on the target service account and that the IAM Credentials API (`iamcredentials.googleapis.com`) is enabled in the project.
- **Terraform tries to use a different project:** Check if your `.tf` files hardcode `project = ...` or if `--gcp-profile` / `rules[].gcp.default_profile` was set so `GOOGLE_CLOUD_PROJECT` is populated.
- **Inside a strict agent sandbox:** Make sure the sandbox permits loopback connections to `127.0.0.1` so `gcloud`/`terraform` can reach `GCE_METADATA_HOST` (see [Agent Isolation & Anti-Bypass Guide](agent-isolation.md)).
