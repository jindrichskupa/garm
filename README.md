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
- **AWS Provider (`credsd` + `aws-cli`)**:
  - `credsd` backend: always passes `--agentic` to `creds get`, supports `--account`/`--role` and `--policy` (inline or `file://`).
  - `aws-cli` backend: works directly with classic `~/.aws/config` & `~/.aws/credentials` (static keys, AWS SSO, `role_arn` + `session_policy`), monitoring `~/.aws/sso/cache` for expired SSO logins.
  - Enforces global `deny_credentials` patterns before executing `creds`/`aws`, and coalesces concurrent fetches with singleflight + expiration-aware caching.
  - Extensible `Provider` interface designed for future `gcp` and `azure` providers without rewriting the core broker.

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
- All `AWS_*` and `CREDSD_*` environment variables are stripped.
- `AWS_SHARED_CREDENTIALS_FILE=/dev/null` and `AWS_EC2_METADATA_DISABLED=true` are enforced.
- `AWS_CONFIG_FILE` points to a temporary `0600` file containing zero secrets, wiring every profile via `credential_process = garm cred aws <profile>`.
- When the command exits (or dies unexpectedly, caught by the PID reaper), the temporary config file and session token are automatically cleaned up.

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
