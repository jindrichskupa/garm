# Azure Setup & Usage

`garm` mints short-lived Azure access tokens on the host via `az account get-access-token` and exposes an App Service / Managed Identity (`IDENTITY_ENDPOINT` & `MSI_ENDPOINT`) compatible HTTP endpoint to wrapped agent sessions.

Agents never see `~/.azure` (`msal_token_cache.*`, `azureProfile.json`), yet **Terraform (`provider "azurerm"` + `backend "azurerm"`)**, **Azure SDKs (`DefaultAzureCredential`)**, and **`az login --identity`** work natively.

---

## 1. Host Prerequisites

Authenticate the Azure CLI on the host (outside any agent sandbox):

```bash
# Standard login
az login

# Multi-tenant login (when profiles span different Entra ID tenants)
az login --tenant aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee

# Verify active subscriptions
az account list -o table
```

---

## 2. Configuration (`~/.config/garm/config.yaml`)

```yaml
azure:
  # Optional overrides:
  # az_bin: "az"
  # azure_config_dir: "~/.azure"

  # Global hard guards: garm refuses to mint tokens matching these glob patterns.
  deny_subscriptions:
    - "00000000-prod-root-*"
  deny_tenants:
    - "ffffffff-restricted-*"

  profiles:
    dev:
      subscription: "11111111-2222-3333-4444-555555555555"
      tenant: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
      # Optional: restrict which Azure resource audiences this profile may request.
      # Here: allow ARM + Blob Storage (for Terraform state), implicitly block Key Vault.
      allowed_resources:
        - "https://management.azure.com"
        - "https://storage.azure.com"
      max_ttl: "2h"

    prod:
      subscription: "99999999-8888-7777-6666-555555555555"
      tenant: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
      allowed_resources:
        - "https://management.azure.com"
        - "https://storage.azure.com"
      policy: "ask"                # always require JIT approval
      max_ttl: "30m"
```

### Azure Profile Reference

| Field | Description |
| --- | --- |
| `subscription` | Azure subscription ID (passed as `--subscription` to `az` and exported as `ARM_SUBSCRIPTION_ID` in `garm run`). |
| `tenant` | Optional Entra ID tenant ID (passed as `--tenant` and exported as `ARM_TENANT_ID`). |
| `resource` | Default token resource audience when the caller does not pass `?resource=` (defaults to `https://management.azure.com/`). |
| `allowed_resources` | Optional allowlist of glob patterns for requested `?resource=` audiences (trailing `/` and case are normalized). When empty, all resources are allowed. |
| `policy` | Optional policy floor: `deny`, `ask`, or `allow`. |
| `max_ttl` | Hard upper bound for session grants (e.g. `30m`, `2h`). |

### Common `allowed_resources` Audiences

| Use case | Resource URI |
| --- | --- |
| Azure Resource Manager (Terraform `azurerm`, `az group`, etc.) | `https://management.azure.com` |
| Azure Blob Storage (Terraform `backend "azurerm"` with `use_azuread_auth = true`) | `https://storage.azure.com` |
| Microsoft Graph (Entra ID / `azuread` Terraform provider) | `https://graph.microsoft.com` |
| Azure Key Vault data plane (omit from `allowed_resources` to block secret reads!) | `https://vault.azure.net` |
| Azure Container Registry / AKS | `https://management.azure.com` |

---

## 3. How `garm run` Wires Azure Tools

When at least one Azure profile is configured in `garmd`, `garm run` automatically:

1. Strips all host `AZURE_*`, `ARM_*`, `IDENTITY_ENDPOINT`, `IDENTITY_HEADER`, `MSI_ENDPOINT`, and `MSI_SECRET` variables.
2. Creates an isolated empty `0700` `AZURE_CONFIG_DIR` directory (removed on exit).
3. When a default Azure profile is selected (via `--azure-profile`, `--profile azure:<name>`, or `rules[].azure.default_profile`), injects:
   - `IDENTITY_ENDPOINT` & `MSI_ENDPOINT` pointing to `http://127.0.0.1:17492/v1/azure/<profile>`
   - `IDENTITY_HEADER` & `MSI_SECRET` set to the per-session `GARM_TOKEN`
   - `ARM_USE_MSI=true` and `ARM_MSI_ENDPOINT` (for Terraform `azurerm`)
   - `ARM_SUBSCRIPTION_ID` and `ARM_TENANT_ID` (when configured on the profile)

### Running with `agent_http: ""` (Unix-Socket-Only Daemon)

If you disable the global loopback listener (`agent_http: ""`), `garm run` automatically starts an **ephemeral per-session loopback MSI proxy** on `127.0.0.1:<ephemeral-port>` that forwards `IDENTITY_ENDPOINT`/`MSI_ENDPOINT` requests over `agent.sock` and shuts down when the wrapped command exits.

---

## 4. Usage Examples

### Terraform (`azurerm` + `backend "azurerm"`)

Terraform picks up `ARM_USE_MSI=true`, `ARM_MSI_ENDPOINT`, `MSI_SECRET`, `ARM_SUBSCRIPTION_ID`, and `ARM_TENANT_ID` automatically:

```bash
garm run --allow azure:dev --azure-profile dev -- terraform plan
```

If you use Azure Storage remote state with Entra ID auth (`use_azuread_auth = true` in `backend "azurerm"`), make sure `https://storage.azure.com` is included in `allowed_resources` (or leave `allowed_resources` unset).

### Azure CLI (`az`)

Because `AZURE_CONFIG_DIR` starts empty inside `garm run`, run `az login --identity` once inside the wrapped session to bind `az` to `garm`'s `IDENTITY_ENDPOINT`:

```bash
garm run --allow azure:dev --azure-profile dev -- sh -c 'az login --identity --allow-no-subscriptions >/dev/null && az group list -o table'
```

### Azure SDKs & Direct Token Fetch

Python (`azure-identity`), Go (`azidentity`), Node.js (`@azure/identity`), and .NET (`Azure.Identity`) `DefaultAzureCredential` automatically detect `IDENTITY_ENDPOINT` + `IDENTITY_HEADER` (App Service Managed Identity flow) with zero code changes.

You can also fetch tokens directly via CLI:

```bash
# Default resource (ARM)
garm cred azure dev --raw

# Specific resource audience (e.g. Blob Storage)
garm cred azure dev --resource https://storage.azure.com/ --raw
```

### Automatic Per-Repo Rules

```yaml
rules:
  - match: "~/Src/azure-platform/**"
    azure:
      default_profile: "dev"
      allow: ["dev"]
      ask: ["prod"]
```

---

## 5. Troubleshooting

- **`Please run 'az login' to setup account` on host:** Your host `az` token expired. Run `az login` (or `az login --tenant <id>`) outside `garm run`.
- **`resource "..." is not allowed by azure.profiles.<name>.allowed_resources`:** A tool (such as Terraform `backend "azurerm"` requesting `https://storage.azure.com/` or `azuread` requesting `https://graph.microsoft.com/`) asked for an audience not listed in `allowed_resources`. Add the audience if intended, or keep it blocked.
- **No `IDENTITY_ENDPOINT` set inside `garm run`:** Make sure a default Azure profile was selected via `--azure-profile <name>`, `--profile azure:<name>`, or `rules[].azure.default_profile`.
- **Inside a strict agent sandbox:** Ensure loopback connections to `127.0.0.1` are permitted so Terraform / Azure SDKs / `az` can reach `IDENTITY_ENDPOINT` (see [Agent Isolation & Anti-Bypass Guide](agent-isolation.md)).
