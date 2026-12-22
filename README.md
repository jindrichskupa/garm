# `garm` — Per-Agent Cloud Credential Broker

`garm` brokers short-lived cloud credentials per running coding-agent session (e.g. Claude Code, Antigravity) with per-session allowlists, TTL caps, just-in-time (`ask`) approval, instant kill-switch (`pause` / `revoke`), live config reload, and audit logging — keeping `credsd` and `~/.aws` completely outside the agent's sandbox.

![garm ui — JIT approval, expired SSO alert, live sessions and audit log](docs/images/garm-ui-ask.png)

![garm ui — per-session profile checkboxes and TTL countdowns](docs/images/garm-ui-profiles.png)

## Architecture

- **Agent Plane** (`~/.local/state/garm/agent.sock` + optional `127.0.0.1:17492`):
  - Serves `GET /v1/{provider}/{profile}` authenticated by an opaque per-session bearer token (`GARM_TOKEN`, stored only as SHA-256 in `garmd`).
  - Inside a sandbox (e.g. Claude Code `sandbox.network.allowUnixSockets`), allow **only** `agent.sock` while blocking `credsd`, `~/.aws`, and `admin.sock`.
- **Admin Plane** (`~/.local/state/garm/admin.sock`, `0600` Unix socket only):
  - Used by `garm run`, admin CLI commands (`ls`, `grant`, `revoke`, `pause`, `asks`, `approve`, `deny`, `logs`, `status`, `reload`), and the interactive `garm ui` Bubble Tea TUI.
- **Cloud Providers (`aws`, `gcp`)**:
  - **AWS (`credsd` + `aws-cli`)**: `credsd` always passes `--agentic` with `--account`/`--role`/`--policy`; `aws-cli` works directly with classic `~/.aws` (static keys, AWS SSO, `role_arn` + `session_policy`) and monitors `~/.aws/sso/cache`. Enforces `deny_credentials` guards + singleflight cache.
  - **GCP (`gcloud`)**: mints short-lived OAuth2 tokens on the host via `gcloud auth print-access-token` with optional `--impersonate-service-account`, `--account`, `--project`, `--scopes`, `--lifetime`, `deny_projects` / `deny_service_accounts` guards, and singleflight cache. Inside `garm run`, isolates `CLOUDSDK_CONFIG` (zero `~/.config/gcloud` credentials) and runs a per-session loopback GCE metadata shim (`GCE_METADATA_HOST` / `GCE_METADATA_ROOT`) so **`gcloud`**, **Terraform (`google` provider + `backend "gcs"`)**, and Google Cloud SDKs authenticate and auto-refresh seamlessly.
  - Extensible `Provider` interface designed for future `azure` support without rewriting the core broker.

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
- All `AWS_*`, `CREDSD_*`, `GOOGLE_*`, `CLOUDSDK_*`, and `GCE_METADATA_*` environment variables are stripped.
- `AWS_SHARED_CREDENTIALS_FILE=/dev/null` and `AWS_EC2_METADATA_DISABLED=true` are enforced; `AWS_CONFIG_FILE` points to a temporary `0600` file containing zero secrets.
- When GCP profiles are configured, `CLOUDSDK_CONFIG` points to an isolated temporary `0700` directory with zero credentials and `GCE_METADATA_HOST` / `GCE_METADATA_ROOT` point to an ephemeral per-session loopback shim proxying token requests through `garmd` (automatically supporting `gcloud`, Terraform `google` provider, and Terraform `backend "gcs"`).
- When the command exits (or dies unexpectedly, caught by the PID reaper), all temporary files, the metadata shim, and the session token are automatically cleaned up.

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
