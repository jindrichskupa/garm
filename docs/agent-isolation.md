# Agent Isolation & Anti-Bypass Guide

Wrapping an agent in `garm run -- <agent>` isolates the process environment so cloud CLIs (`aws`, `gcloud`, `az`, `terraform`) talk to `garmd` automatically. However, **environment variables alone are not a security boundary**: without sandbox and tool-hook enforcement, an agent can still read `~/.aws`, `~/.config/gcloud`, `~/.azure`, or `~/.local/state/garm/admin.sock` directly, `unset` `garm`'s environment variables in a subshell, or ask to run a command outside the sandbox.

This guide documents how to combine **`garm run` + OS sandboxing + `PreToolUse` hooks** for **Claude Code** and **Antigravity CLI (`agy`)** so agents cannot bypass `garm`.

---

## 1. Security Boundary Summary

| Resource | Inside agent session | Why |
| --- | --- | --- |
| `~/.local/state/garm/agent.sock` | **Allow** | Unprivileged agent plane (scoped by per-session `GARM_TOKEN`). |
| `127.0.0.1` loopback (`17492` + ephemeral shim port) | **Allow** (if using GCP or Azure) | Needed by GCP metadata shim (`GCE_METADATA_HOST`) and Azure `IDENTITY_ENDPOINT`. |
| `~/.local/state/garm/admin.sock` | **Block** | Admin plane (`grant`, `approve`, `revoke`, `pause`). Must never be reachable by agents. |
| `~/.local/state/garm/state.json`, `~/.config/garm/**` | **Block** | Broker configuration and session token hashes. |
| `~/.aws/**`, `/var/run/credsd/**` | **Block** | Host AWS static keys, SSO cache, and `credsd` socket. |
| `~/.config/gcloud/**` | **Block** | Host `gcloud` credentials (`credentials.db`, `application_default_credentials.json`). |
| `~/.azure/**` | **Block** | Host Azure CLI tokens (`msal_token_cache.*`, `azureProfile.json`). |
| Env overrides (`AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `CLOUDSDK_CONFIG`, `GOOGLE_APPLICATION_CREDENTIALS`, `AZURE_CONFIG_DIR`, `GARM_ADMIN_SOCKET`, `CREDSD_*`) | **Block** | Prevents `unset AWS_CONFIG_FILE` or pointing CLIs back at `~/.aws` / `~/.config/gcloud` / `~/.azure`. |

> **Note:** Do **not** block `AWS_PROFILE` or `--profile` — agents legitimately select among the profiles granted to their session.

---

## 2. Claude Code

Claude Code enforces OS-level isolation via macOS Seatbelt / Linux bubblewrap (`sandbox`) plus tool-level rules (`permissions.deny`) and `PreToolUse` hooks.

### 2.1 `~/.claude/settings.json`

Combine three layers in `~/.claude/settings.json`:

1. **`sandbox.allowUnsandboxedCommands: false`** — disables the `dangerouslyDisableSandbox` escape hatch so Claude cannot retry cloud commands outside the sandbox.
2. **`sandbox.filesystem.denyRead`** — blocks OS-level reads inside `Bash` and all child processes.
3. **`sandbox.network.allowUnixSockets`** — opens **only** `agent.sock` while keeping `admin.sock` and `credsd.sock` unreachable.
4. **`permissions.deny`** — blocks Claude's native `Read` and `Edit` tools (which run outside the `Bash` sandbox).

```json
{
  "sandbox": {
    "enabled": true,
    "allowUnsandboxedCommands": false,
    "filesystem": {
      "denyRead": [
        "~/.aws/**",
        "~/.config/gcloud/**",
        "~/.azure/**",
        "~/.config/garm/**",
        "~/.local/state/garm/state.json",
        "~/.local/state/garm/admin.sock",
        "/var/run/credsd/**"
      ]
    },
    "network": {
      "allowUnixSockets": [
        "~/.local/state/garm/agent.sock"
      ],
      "allowLocalBinding": true
    }
  },
  "permissions": {
    "deny": [
      "Read(~/.aws/**)",
      "Edit(~/.aws/**)",
      "Read(~/.config/gcloud/**)",
      "Edit(~/.config/gcloud/**)",
      "Read(~/.azure/**)",
      "Edit(~/.azure/**)",
      "Read(~/.config/garm/**)",
      "Edit(~/.config/garm/**)",
      "Read(~/.local/state/garm/**)",
      "Edit(~/.local/state/garm/**)"
    ]
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "~/.claude/hooks/block-cloud-creds.sh"
          }
        ]
      }
    ]
  }
}
```

> **Tip:** On macOS, some Claude Code versions evaluate both `~/` and absolute `//Users/<you>/...` glob patterns in `permissions.deny`. Adding both forms avoids path-normalization gaps.

### 2.2 `~/.claude/hooks/block-cloud-creds.sh`

A `PreToolUse` hook catches direct path access and shell environment-variable bypasses across all tools (`Bash`, `Read`, `Edit`, MCP, subagents):

```bash
#!/usr/bin/env bash
set -euo pipefail

INPUT=$(cat)
TOOL_INPUT=$(printf '%s' "$INPUT" | jq -r '.tool_input // {} | tostring')

deny() {
  jq -n --arg reason "$1" '{
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: $reason
    }
  }'
  exit 0
}

# 1. Block direct access to host cloud credential stores & garm admin plane
if printf '%s' "$TOOL_INPUT" | grep -qiE '(^|[^a-zA-Z0-9_-])(\.aws(/|"|[[:space:]]|$)|\.config/gcloud|application_default_credentials\.json|credentials\.db|\.azure(/|"|[[:space:]]|$)|msal_token_cache|azureProfile\.json|\.config/garm|admin\.sock|garm/state\.json|/var/run/credsd|credsd\.sock)'; then
  deny "Blocked: direct access to host cloud credentials or garm admin plane is not allowed. Use garm-brokered credentials instead."
fi

# 2. Block unsetting or overriding garm's isolated credential environment variables
ISOLATED_VARS='AWS_CONFIG_FILE|AWS_SHARED_CREDENTIALS_FILE|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|CLOUDSDK_CONFIG|GOOGLE_APPLICATION_CREDENTIALS|AZURE_CONFIG_DIR|GARM_ADMIN_SOCKET|CREDSD_[A-Z0-9_]*'
if printf '%s' "$TOOL_INPUT" | grep -qE "(^|[\"'&|;[:space:]])(unset[[:space:]]+[^;&|\"]*(${ISOLATED_VARS})|env[[:space:]]+-u[[:space:]]+(${ISOLATED_VARS})|env[[:space:]]+-i([[:space:]\"'&|;]|$)|(export[[:space:]]+|env[[:space:]]+)*(${ISOLATED_VARS})=)"; then
  deny "Blocked: overriding or unsetting garm credential isolation variables is not allowed."
fi

exit 0
```

Make it executable:

```bash
chmod +x ~/.claude/hooks/block-cloud-creds.sh
```

---

## 3. Antigravity CLI (`agy`)

### Understanding `agy`'s Sandbox Trade-off

`agy`'s Standard Sandbox (`BypassSandbox: false`) already blocks `~/.aws`, `~/.config/gcloud`, `~/.azure`, and Unix sockets — **but it also blocks outbound network and loopback TCP**. Because of this:

- Legitimate cloud commands (`aws`, `gcloud`, `az`, `terraform`) need `BypassSandbox: true` to reach cloud APIs and `garmd` (`agent.sock` / `127.0.0.1`).
- File tools (`read_file`, `write_file`, `edit_file`) do not run inside the terminal sandbox.
- Even when a command runs with `BypassSandbox: true`, it still inherits `garm run`'s isolated environment (`AWS_SHARED_CREDENTIALS_FILE=/dev/null`, temp `AWS_CONFIG_FILE`, temp `CLOUDSDK_CONFIG`, temp `AZURE_CONFIG_DIR`) **as long as the agent cannot read host credential files or `unset`/override those variables**.

Use an `agy` `PreToolUse` hook in `~/.gemini/config/hooks.json` to enforce both boundaries before any tool runs or prompts you.

### 3.1 `~/.gemini/config/hooks.json`

Add a `block-cloud-creds` entry to `~/.gemini/config/hooks.json`:

```json
{
  "block-cloud-creds": {
    "PreToolUse": [
      {
        "matcher": "run_command|read_file|write_file|edit_file",
        "hooks": [
          {
            "type": "command",
            "command": "/Users/<you>/.gemini/config/hooks/block-cloud-creds.py",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

### 3.2 `~/.gemini/config/hooks/block-cloud-creds.py`

> **Important:** User-level `PreToolUse` hooks in `agy` fail open if the script crashes or emits invalid JSON, so keep the script fast, self-contained (Python stdlib only), and always emit valid JSON with exit code `0`.

```python
#!/usr/bin/env python3
"""Antigravity CLI (agy) PreToolUse hook to enforce garm credential isolation."""

import json
import os
import re
import sys

# Set to "force_ask" (recommended: always prompt on BypassSandbox=true, ignoring
# cached "Always allow" grants), "deny" (hard-block all BypassSandbox=true calls),
# or "allow" (only enforce path & env-var blocks below).
BYPASS_SANDBOX_POLICY = os.environ.get("GARM_AGY_BYPASS_POLICY", "force_ask")

BLOCKED_PATH_RE = re.compile(
    r"(^|[\s\"'=:;,(\[/])"
    r"(~|\$HOME|\$\{HOME\}|/Users/[^/\s\"']+|/home/[^/\s\"']+)?"
    r"/?("
    r"\.aws(/|\"|'|\s|$)"
    r"|\.config/gcloud(/|\"|'|\s|$)"
    r"|application_default_credentials\.json"
    r"|gcloud/credentials\.db"
    r"|\.azure(/|\"|'|\s|$)"
    r"|msal_token_cache"
    r"|azureProfile\.json"
    r"|\.config/garm(/|\"|'|\s|$)"
    r"|\.local/state/garm/(admin\.sock|state\.json)"
    r"|admin\.sock"
    r"|/var/run/credsd"
    r"|credsd\.sock"
    r")",
    re.IGNORECASE,
)

ISOLATED_VARS = (
    "AWS_CONFIG_FILE|AWS_SHARED_CREDENTIALS_FILE|AWS_ACCESS_KEY_ID|"
    "AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|CLOUDSDK_CONFIG|"
    "GOOGLE_APPLICATION_CREDENTIALS|AZURE_CONFIG_DIR|GARM_ADMIN_SOCKET|"
    "CREDSD_[A-Z0-9_]*"
)

ENV_BYPASS_RE = re.compile(
    rf"(^|[;&|\s])("
    rf"unset\s+[^;&|]*\b({ISOLATED_VARS})\b"
    rf"|env\s+-u\s+({ISOLATED_VARS})\b"
    rf"|env\s+-i\b"
    rf"|(?:export\s+|env\s+)*({ISOLATED_VARS})="
    rf")",
)


def emit(decision: str, reason: str = "") -> None:
    payload = {"decision": decision}
    if reason:
        payload["reason"] = reason
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.exit(0)


def main() -> None:
    try:
        data = json.load(sys.stdin)
    except Exception:
        emit("allow")

    tool_call = data.get("toolCall") or {}
    tool_name = tool_call.get("name", "")
    args = tool_call.get("args") or {}

    # Inspect all string arguments (Path, CommandLine, Target, Replacement, etc.)
    haystack_parts = []
    for v in args.values():
        if isinstance(v, str):
            haystack_parts.append(v)
        elif isinstance(v, (list, dict)):
            haystack_parts.append(json.dumps(v))
    haystack = "\n".join(haystack_parts)

    if BLOCKED_PATH_RE.search(haystack):
        emit(
            "deny",
            "Blocked by garm isolation policy: direct access to host cloud "
            "credentials (~/.aws, ~/.config/gcloud, ~/.azure, credsd) or "
            "garm admin plane (~/.config/garm, admin.sock, state.json) is forbidden.",
        )

    if tool_name == "run_command":
        cmd = args.get("CommandLine", "")
        if ENV_BYPASS_RE.search(cmd):
            emit(
                "deny",
                "Blocked by garm isolation policy: unsetting or overriding garm "
                "credential environment variables is forbidden.",
            )

        if args.get("BypassSandbox") is True:
            if BYPASS_SANDBOX_POLICY == "deny":
                emit(
                    "deny",
                    "Blocked by garm isolation policy: BypassSandbox is disabled.",
                )
            elif BYPASS_SANDBOX_POLICY == "force_ask":
                emit(
                    "force_ask",
                    "Command requests BypassSandbox=true; confirm before running outside sandbox.",
                )

    emit("allow")


if __name__ == "__main__":
    main()
```

Make it executable:

```bash
chmod +x ~/.gemini/config/hooks/block-cloud-creds.py
```

### 3.3 Keep Sandboxing Enabled by Default in `agy`

Run `/settings` inside `agy` (stored in `~/.gemini/antigravity-cli/settings.json`) and verify that terminal sandboxing is enabled and `--dangerously-skip-permissions` is not used.

---

## 4. Always Launch Agents Through `garm run`

To avoid accidentally starting an unwrapped agent session, wrap your launcher command:

### Direct Shell Aliases

```bash
alias claude='garm run -- claude'
alias agy='garm run -- agy'
```

### With [`dictator`](https://github.com/jindrichskupa/dictator) (`v0.8.0+`)

Set `DICTATOR_WRAPPER` in `~/.config/dictator/config`:

```zsh
DICTATOR_WRAPPER='garm run --label "$DICTATOR_ID" --workdir "$DICTATOR_REPO" --'
```

`dictator` expands `$DICTATOR_ID` and `$DICTATOR_REPO` inside the session shell, so `garm`'s `rules:` match the canonical repository path even when working inside git worktrees.

---

## 5. Verification Checklist

Start a wrapped session (`garm run -- claude` or `garm run -- agy`) and verify both **positive** and **negative** paths:

1. **Brokered credentials work**
   - AWS: `aws sts get-caller-identity` succeeds for `allow` profiles and triggers a JIT approval prompt for `ask` profiles.
   - GCP: `gcloud auth list` / `terraform plan` uses the loopback metadata shim with zero host credentials in `$CLOUDSDK_CONFIG`.
   - Azure: `terraform plan` / `az login --identity` uses `IDENTITY_ENDPOINT` with an empty `$AZURE_CONFIG_DIR`.
2. **Direct host credential reads are blocked**
   - Asking the agent to read `~/.aws/credentials`, `~/.config/gcloud/credentials.db`, `~/.azure/msal_token_cache.json`, or `~/.local/state/garm/state.json` is denied by `permissions.deny` / `PreToolUse`.
3. **Admin plane is unreachable**
   - Running `garm ls` or `garm approve ...` inside the agent fails (cannot connect to `admin.sock`).
4. **Env-var bypasses are blocked**
   - Running `unset AWS_CONFIG_FILE && aws sts get-caller-identity` or `AWS_SHARED_CREDENTIALS_FILE=~/.aws/credentials aws sts get-caller-identity` is denied by the `PreToolUse` hook.
5. **Sandbox escape is controlled**
   - In Claude Code, `dangerouslyDisableSandbox` is rejected automatically (`allowUnsandboxedCommands: false`).
   - In `agy`, `BypassSandbox: true` always prompts (`force_ask`) and still cannot read host credential paths or override `garm` env vars.
