# `garm` — Per-Agent Cloud Credential Broker

`garm` brokers short-lived cloud credentials per running coding-agent session (e.g. Claude Code, Antigravity) with per-session allowlists, TTL caps, just-in-time (`ask`) approval, instant kill-switch (`pause` / `revoke`), live config reload, and audit logging — keeping `credsd` and `~/.aws` completely outside the agent's sandbox.

![garm ui — JIT approval, expired SSO alert, live sessions and audit log](docs/images/garm-ui-ask.png)

![garm ui — per-session profile checkboxes and TTL countdowns](docs/images/garm-ui-profiles.png)

## Architecture

- **Agent Plane** (`~/.local/state/garm/agent.sock` + optional `127.0.0.1:17492`):
  - Serves `GET /v1/{provider}/{profile}` authenticated by an opaque per-session bearer token (`GARM_TOKEN`, stored only as SHA-256 in `garmd`).
  - Inside a sandbox (e.g. Claude Code `sandbox.network.allowUnixSockets`), allow **only** `agent.sock` while blocking `credsd`, `~/.aws`, `~/.config/gcloud`, `~/.azure`, and `admin.sock` (see [Agent Isolation & Anti-Bypass Guide](docs/agent-isolation.md)).
- **Admin Plane** (`~/.local/state/garm/admin.sock`, `0600` Unix socket only):
  - Used by `garm run`, admin CLI commands (`ls`, `grant`, `revoke`, `pause`, `asks`, `approve`, `deny`, `logs`, `status`, `reload`), and the interactive `garm ui` Bubble Tea TUI.
- **Cloud Providers (`aws`, `gcp`, `azure`)**:
  - **AWS (`credsd` + `aws-cli`)**: `credsd` always passes `--agentic` with `--account`/`--role`/`--policy`; `aws-cli` works directly with classic `~/.aws` (static keys, AWS SSO, `role_arn` + `session_policy`) and monitors `~/.aws/sso/cache`. Enforces `deny_credentials` guards + singleflight cache.
  - **GCP (`gcloud`)**: mints short-lived OAuth2 tokens on the host via `gcloud auth print-access-token` with optional `--impersonate-service-account`, `--account`, `--project`, `--scopes`, `--lifetime`, `deny_projects` / `deny_service_accounts` guards, and singleflight cache. Inside `garm run`, isolates `CLOUDSDK_CONFIG` (zero `~/.config/gcloud` credentials) and runs a per-session loopback GCE metadata shim (`GCE_METADATA_HOST` / `GCE_METADATA_ROOT`) so **`gcloud`**, **Terraform (`google` provider + `backend "gcs"`)**, and Google Cloud SDKs authenticate and auto-refresh seamlessly.
  - **Azure (`az`)**: mints short-lived tokens on the host via `az account get-access-token` with `--subscription`, `--tenant`, dynamic `?resource=` audiences (ARM, Blob Storage, Graph, etc.), `deny_subscriptions` / `deny_tenants` / `allowed_resources` guards (e.g. block Key Vault while allowing ARM + Storage), and per-resource singleflight cache. Inside `garm run`, isolates `AZURE_CONFIG_DIR` and injects `IDENTITY_ENDPOINT`/`IDENTITY_HEADER`, `MSI_ENDPOINT`/`MSI_SECRET`, and `ARM_USE_MSI=true` so **Terraform (`azurerm` + `backend "azurerm"`)**, **Azure SDKs (`DefaultAzureCredential`)**, and `az login --identity` work natively.

## Install

### Homebrew

```bash
brew install jindrichskupa/tap/garm
brew services start garm
```

### From Source

```bash
go install github.com/jindrichskupa/garm/cmd/garm@latest
```

## Quick Start

```bash
# 1. Create starter config (~/.config/garm/config.yaml)
garm init                    # for credsd
# OR for classic ~/.aws/config & ~/.aws/credentials (static keys, SSO, assume-role):
garm init --backend aws-cli

# 2. Start the broker daemon (outside the agent sandbox — or use `brew services start garm`)
garm serve

# 3. Open the live TUI dashboard (optional)
garm ui

# 4. Launch an agent wrapped in an isolated session
garm run -- claude
```

`garm serve` automatically live-reloads `~/.config/garm/config.yaml` on save (and also responds to `garm reload` or `SIGHUP`), persists session token hashes (`~/.local/state/garm/state.json`) and audit logs (`~/.local/state/garm/audit.jsonl`) across restarts, and sends desktop notifications (or an interactive macOS approval dialog with `notifications.mode: "dialog"`) for JIT `ask` requests and expired AWS SSO / `creds` logins.

### Using Classic `~/.aws` Profiles (`backend: "aws-cli"`)

If you don't run `credsd`, set `aws.backend: "aws-cli"` in `~/.config/garm/config.yaml`:

```yaml
aws:
  backend: "aws-cli"
  deny_credentials:
    - "*-admin"
    - "*-root-sso"
    - "*break-glass*"
  profiles:
    dev:
      aws_profile: "my-dev-profile" # profile from ~/.aws/config or ~/.aws/credentials
      region: "eu-west-1"
      max_ttl: "2h"
    prod:
      aws_profile: "my-base-profile"
      role_arn: "arn:aws:iam::111122223333:role/AgentReadOnly" # optional STS assume-role
      session_policy_file: "~/.config/garm/policies/deny-secrets.json"
      policy: "ask"
      max_ttl: "30m"
```

Inside a wrapped session:
- All `AWS_*`, `CREDSD_*`, `GOOGLE_*`, `CLOUDSDK_*`, `GCE_METADATA_*`, `AZURE_*`, `ARM_*`, `IDENTITY_*`, and `MSI_*` environment variables are stripped.
- `AWS_SHARED_CREDENTIALS_FILE=/dev/null` and `AWS_EC2_METADATA_DISABLED=true` are enforced; `AWS_CONFIG_FILE` points to a temporary `0600` file containing zero secrets.
- When GCP profiles are configured, `CLOUDSDK_CONFIG` points to an isolated temporary `0700` directory with zero credentials and `GCE_METADATA_HOST` / `GCE_METADATA_ROOT` point to an ephemeral per-session loopback shim proxying token requests through `garmd` (automatically supporting `gcloud`, Terraform `google` provider, and Terraform `backend "gcs"`).
- When Azure profiles are configured, `AZURE_CONFIG_DIR` points to an isolated empty `0700` directory and `IDENTITY_ENDPOINT` / `MSI_ENDPOINT` / `ARM_USE_MSI=true` point to `garmd`'s `/v1/azure/{profile}` endpoint authenticated by `GARM_TOKEN`.
- When the command exits (or dies unexpectedly, caught by the PID reaper), all temporary files, shims, and the session token are automatically cleaned up.

### Using GCP (`gcloud` & Terraform with GCS State)

Add a `gcp:` block to `~/.config/garm/config.yaml`:

```yaml
gcp:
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
      impersonate_service_account: "agent-ro@acme-prod-456.iam.gserviceaccount.com"
      policy: "ask" # JIT approval via macOS dialog or `garm ui`
      max_ttl: "30m"

rules:
  - match: "~/Src/acme/*"
    gcp:
      default_profile: "dev"
      allow: ["dev"]
      ask: ["prod"]
```

Then run `gcloud` or `terraform` (including GCS remote state) directly inside `garm run`:

```bash
garm run --allow gcp:dev --gcp-profile dev -- gcloud storage ls
garm run --allow gcp:dev --gcp-profile dev -- terraform plan
# Or fetch a raw access token explicitly:
garm cred gcp dev --raw
```

### Using Azure (`IDENTITY_ENDPOINT`, Terraform `azurerm`, & `az`)

Add an `azure:` block to `~/.config/garm/config.yaml`:

```yaml
azure:
  deny_subscriptions:
    - "00000000-prod-root-*"
  profiles:
    dev:
      subscription: "11111111-2222-3333-4444-555555555555"
      tenant: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
      # Optional: allow ARM + Blob Storage state, block Key Vault secrets
      allowed_resources:
        - "https://management.azure.com"
        - "https://storage.azure.com"
      max_ttl: "2h"
    prod:
      subscription: "99999999-8888-7777-6666-555555555555"
      policy: "ask" # JIT approval via macOS dialog or `garm ui`
      max_ttl: "30m"

rules:
  - match: "~/Src/my-azure-repo/*"
    azure:
      default_profile: "dev"
      allow: ["dev"]
      ask: ["prod"]
```

Then run Terraform (`azurerm` + `backend "azurerm"`), Azure SDK scripts (`DefaultAzureCredential`), or `az login --identity` inside `garm run`:

```bash
garm run --allow azure:dev --azure-profile dev -- terraform plan
garm run --allow azure:dev --azure-profile dev -- sh -c 'az login --identity && az group list'
# Or fetch a token for a specific resource audience:
garm cred azure dev --resource https://storage.azure.com/ --raw
```

## Documentation

- **[AWS Setup & Usage](docs/aws.md)** — `credsd` vs `aws-cli`, AWS SSO, `role_arn` + session policies, Terraform `aws` / `s3` backend
- **[GCP Setup & Usage](docs/gcp.md)** — `gcloud`, service-account impersonation, loopback GCE metadata shim, Terraform `google` / `gcs` backend
- **[Azure Setup & Usage](docs/azure.md)** — `az`, `IDENTITY_ENDPOINT` / `MSI_ENDPOINT`, `allowed_resources` guards, Terraform `azurerm` / Azure SDKs
- **[Configuration & Multi-Cloud Guide](docs/configuration.md)** — complete `config.yaml` reference, multi-cloud `rules:`, `garm run` flags, interactive macOS approval dialogs, runtime grants/kill-switch
- **[Agent Isolation & Anti-Bypass Guide](docs/agent-isolation.md)** — locking down Claude Code and Antigravity CLI (`agy`) with sandboxes and `PreToolUse` hooks

## Hardening Agents (Preventing Bypass)

`garm run` isolates environment variables, but agents also need sandbox and `PreToolUse` hook rules so they cannot read `~/.aws`, `~/.config/gcloud`, `~/.azure`, `credsd`, or `admin.sock` directly, `unset` `garm`'s env vars, or escape the sandbox.

See **[docs/agent-isolation.md](docs/agent-isolation.md)** for ready-to-use hardening configs, `PreToolUse` hooks, and a verification checklist for:
- **Claude Code** (`sandbox.allowUnsandboxedCommands: false`, `sandbox.filesystem.denyRead`, `sandbox.network.allowUnixSockets`, `permissions.deny`, and `PreToolUse` hook)
- **Antigravity CLI (`agy`)** (`PreToolUse` hook in `~/.gemini/config/hooks.json` with path/env blocks and `BypassSandbox` `force_ask` / `deny` policy)
- **Wrapper setup** (shell aliases and `dictator` `DICTATOR_WRAPPER`)

## Admin Commands & Interactive TUI

```bash
garm ui                                   # interactive Bubble Tea dashboard (live sessions, checkboxes, JIT asks, audit log)
garm status                               # daemon health + upstream credsd / AWS SSO status + config warnings
garm reload                               # trigger immediate live config reload
garm ls                                   # list active agent sessions and grants
garm grant <session> aws:shared 1h        # grant profile with TTL (capped by profile max_ttl)
garm revoke <session> aws:shared          # revoke a single grant
garm revoke <session>                     # revoke entire session immediately
garm pause <session>                      # kill-switch: deny all fetches for this session
garm resume <session>                     # resume paused session
garm asks                                 # list pending JIT approval requests
garm approve <ask-id> 15m                 # approve JIT request and grant for 15m (or --once)
garm deny <ask-id>                        # deny JIT request
garm logs -f                              # stream live audit logs
```

## Releases

Versions are git tags. Pushing `vX.Y.Z` runs `go vet` + `go test -race ./...`, publishes prebuilt darwin/linux binaries via GoReleaser, and updates `Formula/garm.rb` in `jindrichskupa/homebrew-tap` (using `HOMEBREW_TAP_TOKEN`):

```bash
git tag -a v0.1.0 -m 'v0.1.0'
git push origin v0.1.0
```

## Development

```bash
go test -race ./...
go build ./cmd/garm
```

## License

MIT — see [LICENSE](LICENSE).
