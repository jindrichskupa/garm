# Configuration & Multi-Cloud Guide

`garm` reads its configuration from `~/.config/garm/config.yaml` (override with `GARM_CONFIG` or `--config / -c`).

`garm serve` watches the config file and **live-reloads** changes on save (you can also trigger reload manually with `garm reload` or `SIGHUP`).

---

## 1. Full Multi-Cloud `config.yaml` Example

```yaml
# Agent plane (unprivileged; allow only agent.sock inside agent sandboxes)
agent_socket: "~/.local/state/garm/agent.sock"
agent_http: "127.0.0.1:17492"   # set to "" to disable TCP listener (Azure falls back to a per-session loopback proxy)

# Admin plane (0600 Unix socket; never expose to agents)
admin_socket: "~/.local/state/garm/admin.sock"

# Persistence across `garm serve` restarts (set to "" to disable)
state_file: "~/.local/state/garm/state.json"
audit_file: "~/.local/state/garm/audit.jsonl"

# Authorization defaults
default_policy: "deny"          # deny | ask | allow
ask_timeout: "45s"

# Desktop notifications for JIT `ask` requests and expired upstream logins
notifications:
  enabled: true
  mode: "dialog"                # "banner" (default) | "dialog" (interactive macOS Deny / Allow 15m / Allow popup)
  sound: "Glass"                # set to "" for silent banner notifications
  # command: "/path/to/custom-hook.sh"

aws:
  backend: "aws-cli"            # "credsd" (default) or "aws-cli"
  deny_credentials:
    - "*-admin"
    - "*-root*"
  profiles:
    dev:
      aws_profile: "acme-dev"
      region: "eu-west-1"
      max_ttl: "2h"
    prod:
      aws_profile: "acme-prod-ro"
      region: "eu-west-1"
      policy: "ask"
      max_ttl: "30m"

gcp:
  deny_projects:
    - "*-prod-root"
  deny_service_accounts:
    - "*owner@*"
  profiles:
    dev:
      project: "acme-dev-123"
      impersonate_service_account: "agent-ro@acme-dev-123.iam.gserviceaccount.com"
      max_ttl: "2h"
    prod:
      project: "acme-prod-456"
      impersonate_service_account: "agent-ro@acme-prod-456.iam.gserviceaccount.com"
      policy: "ask"
      max_ttl: "30m"

azure:
  deny_subscriptions:
    - "00000000-prod-root-*"
  profiles:
    dev:
      subscription: "11111111-2222-3333-4444-555555555555"
      tenant: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
      allowed_resources:
        - "https://management.azure.com"
        - "https://storage.azure.com"
      max_ttl: "2h"
    prod:
      subscription: "99999999-8888-7777-6666-555555555555"
      tenant: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
      policy: "ask"
      max_ttl: "30m"

# Path rules automatically applied by `garm run` based on working directory (or DICTATOR_REPO)
rules:
  - match: "~/Src/multi-cloud-infra/**"
    aws:
      default_profile: "dev"
      allow: ["dev"]
      ask: ["prod"]
    gcp:
      default_profile: "dev"
      allow: ["dev"]
      ask: ["prod"]
    azure:
      default_profile: "dev"
      allow: ["dev"]
      ask: ["prod"]
```

---

## 2. How Path Rules (`rules:`) Work

When you start a session with `garm run`, `garmd` matches the working directory against every entry in `rules:` in order and merges all matching rules:

- `match: "~/Src/acme/**"` matches `~/Src/acme` and any nested subdirectory.
- `match: "~/Src/acme/*"` matches any child directory (and its subdirectories).
- For each provider (`aws`, `gcp`, `azure`):
  - `default_profile` — last matching rule wins.
  - `allow`, `ask`, `deny` — merged across matching rules.
- **Profile policy floor:** if a profile has `policy: "ask"` or `policy: "deny"` in `profiles:`, a rule cannot downgrade it to `allow`.
- **Git worktrees & `dictator`:** if the working directory doesn't match directly (e.g. a worktree under `~/.local/state/dictator/worktrees/...`), pass `--workdir <repo-path>` — for example in `~/.config/dictator/config` with [`dictator`](https://github.com/jindrichskupa/dictator) (`v0.8.0+`):

  ```zsh
  DICTATOR_WRAPPER='garm run --label "$DICTATOR_ID" --workdir "$DICTATOR_REPO" --'
  ```

---

## 3. Running Multi-Cloud Sessions

You can grant and select profiles across AWS, GCP, and Azure in a single `garm run` invocation:

```bash
garm run \
  --label "infra-review" \
  --allow aws:dev --allow gcp:dev --allow azure:dev \
  --ask aws:prod --ask gcp:prod --ask azure:prod \
  --profile dev \
  --gcp-profile dev \
  --azure-profile dev \
  --ttl 1h \
  -- claude
```

### Flag Summary (`garm run`)

| Flag | Description |
| --- | --- |
| `--label` | Human-readable label shown in `garm ui`, `garm ls`, and approval dialogs. |
| `--allow` | Repeatable list of profiles to allow (e.g. `aws:dev`, `gcp:dev`, `azure:dev`; bare names default to `aws:`). |
| `--ask` | Repeatable list of profiles requiring JIT approval. |
| `--deny` | Repeatable list of profiles explicitly denied for this session. |
| `--ttl` | Initial TTL for `--allow` grants (capped by each profile's `max_ttl`). |
| `--profile` | Default AWS profile (also accepts `gcp:<name>` or `azure:<name>`). |
| `--gcp-profile` | Default GCP profile for `gcloud` / Terraform metadata shim. |
| `--azure-profile` | Default Azure profile for `IDENTITY_ENDPOINT` / Terraform `azurerm`. |
| `--workdir` | Override working directory used to evaluate `rules:`. |

---

## 4. Runtime Control & Live Approvals

While an agent session is running, you can change its permissions on the fly without restarting it:

```bash
# Interactive TUI dashboard (sessions, per-profile checkboxes, TTL countdowns, asks, audit log)
garm ui

# Grant a profile temporarily from CLI
garm grant <session-id> aws:prod 15m
garm grant <session-id> gcp:prod 15m
garm grant <session-id> azure:prod 15m

# Revoke a single grant or kill the entire session immediately
garm revoke <session-id> aws:prod
garm revoke <session-id>

# Instant kill-switch (denies all credential fetches until resumed)
garm pause <session-id>
garm resume <session-id>

# Handle pending JIT approval requests from CLI
garm asks
garm approve <ask-id> 15m       # or: garm approve <ask-id> --once
garm deny <ask-id>

# Inspect daemon health, upstream login status, config warnings, and live audit stream
garm status
garm logs -f
```

### Notifications (`notifications.mode`)

- **`"banner"`** *(default)*: sends a macOS desktop notification via `osascript` (with fallback to `terminal-notifier` / `notify-send`). Approve in `garm ui` or via `garm approve`.
- **`"dialog"`** *(macOS)*: pops up a native modal dialog with **Deny / Allow 15m / Allow** buttons so you can approve or deny JIT requests with a single click even when `garm ui` isn't open.

---

## 5. Related Guides

- [AWS Setup & Usage](aws.md)
- [GCP Setup & Usage](gcp.md)
- [Azure Setup & Usage](azure.md)
- [Agent Isolation & Anti-Bypass Guide](agent-isolation.md)
