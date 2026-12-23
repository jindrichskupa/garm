# AWS Setup & Usage

`garm` brokers short-lived AWS credentials to agents via AWS's standard [`credential_process`](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sourcing-external.html) protocol. Agents never see `~/.aws` or `credsd`; inside `garm run`, `AWS_CONFIG_FILE` points to a temporary secret-free INI file and `AWS_SHARED_CREDENTIALS_FILE=/dev/null` is enforced.

---

## 1. Choosing a Backend (`credsd` vs `aws-cli`)

`garm` supports two AWS backends — set the default under `aws.backend` and optionally override per profile via `aws.profiles.<name>.backend`:

| Backend | How host authenticates | Best for |
| --- | --- | --- |
| `credsd` *(default)* | Calls `creds get --agentic ...` against your host `credsd` daemon | Centralized credential daemon with native `--agentic`, `--account`, `--role`, and `--policy` support |
| `aws-cli` | Calls `aws configure export-credentials` (plus optional `aws sts assume-role`) using host `~/.aws/config` & `~/.aws/credentials` | Classic AWS CLI setups: AWS IAM Identity Center (SSO), static keys, or `role_arn` assume-role without running `credsd` |

---

## 2. Host Prerequisites

### Using `aws-cli`
Make sure your host profiles work normally outside `garm`:

```bash
# For AWS IAM Identity Center (SSO):
aws sso login --profile my-dev-profile

# Verify host credentials work:
aws sts get-caller-identity --profile my-dev-profile
```

`garmd` monitors `~/.aws/sso/cache` (override with `aws.aws_sso_cache_dir`) to display SSO status in `garm status` and send desktop alerts when an agent hits an expired SSO token.

### Using `credsd`
Ensure `credsd` is running on the host and `creds` is in `PATH` (or set `aws.creds_bin` / `aws.creds_socket`).

---

## 3. Configuration (`~/.config/garm/config.yaml`)

### Example: `aws-cli` Backend (SSO, Static Keys, Optional Assume-Role)

```yaml
aws:
  backend: "aws-cli"
  # Optional path overrides (defaults to host aws-cli standard paths):
  # aws_bin: "aws"
  # aws_config_file: "~/.aws/config"
  # aws_shared_credentials_file: "~/.aws/credentials"
  # aws_sso_cache_dir: "~/.aws/sso/cache"

  # Hard guard: garm refuses to mint credentials matching these glob patterns.
  deny_credentials:
    - "*-admin"
    - "*-root-sso"
    - "*break-glass*"

  profiles:
    dev:
      aws_profile: "my-dev-sso"   # profile name in ~/.aws/config
      region: "eu-west-1"
      max_ttl: "2h"

    prod:
      aws_profile: "my-prod-base"
      region: "eu-west-1"
      # Optional: assume a narrower IAM role on the host before handing creds to the agent
      role_arn: "arn:aws:iam::111122223333:role/AgentReadOnly"
      # Optional inline JSON or path to a JSON IAM session policy (mutually exclusive)
      session_policy_file: "~/.config/garm/policies/deny-secrets.json"
      policy: "ask"               # always require JIT approval
      max_ttl: "30m"
```

### Example: `credsd` Backend (with Per-Profile Override)

```yaml
aws:
  backend: "credsd"
  # creds_bin: "creds"
  # creds_socket: "/var/run/credsd/credsd.sock"
  deny_credentials:
    - "*-admin"

  profiles:
    dev:
      credential: "acme-dev"
      account: "111122223333"     # account & role must be set together when used
      role: "AgentDeveloper"
      region: "eu-west-1"
      max_ttl: "2h"

    prod-ro:
      credential: "acme-prod"
      session_policy: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:Get*","ec2:Describe*"],"Resource":"*"}]}'
      region: "eu-west-1"
      policy: "ask"
      max_ttl: "30m"

    sandbox-legacy:
      backend: "aws-cli"          # override backend just for this profile
      aws_profile: "legacy-dev"
      region: "us-east-1"
```

### AWS Profile Reference

| Field | Description |
| --- | --- |
| `credential` / `aws_profile` | Upstream credential name in `credsd` or profile name in `~/.aws/config`. (`aws_profile` is an alias for `credential`.) |
| `backend` | Optional per-profile override: `"credsd"` or `"aws-cli"`. |
| `region` | Written into the generated `AWS_CONFIG_FILE` for this profile. |
| `account` & `role` | `credsd`: passed as `--account` and `--role` (must either both be set or both be omitted). |
| `role_arn` | `aws-cli`: runs `aws sts assume-role --role-arn ...` on the host before returning credentials. |
| `session_policy` | Inline JSON IAM session policy (cannot be combined with `session_policy_file`). |
| `session_policy_file` | Path to a JSON IAM session policy file (supports `~/`). |
| `policy` | Optional profile policy floor: `deny`, `ask`, or `allow`. Setting `ask` guarantees JIT approval even if a rule allows it. |
| `max_ttl` | Hard upper bound for session grants (e.g. `30m`, `2h`). |

---

## 4. Usage Inside `garm run`

### What `garm run` Injects
- Strips all host `AWS_*` and `CREDSD_*` variables.
- Sets `AWS_SHARED_CREDENTIALS_FILE=/dev/null`, `AWS_EC2_METADATA_DISABLED=true`, `AWS_SDK_LOAD_CONFIG=1`.
- Writes a temporary `0600` `AWS_CONFIG_FILE` containing `[default]` (if a default AWS profile is selected) and `[profile <name>]` entries backed by `credential_process = garm cred aws <name>`.

### CLI & Terraform Examples

```bash
# Run with explicit allowlist & default AWS profile
garm run --allow aws:dev --profile dev -- aws sts get-caller-identity

# Select a different granted profile via AWS_PROFILE or --profile
garm run --allow aws:dev --ask aws:prod --profile dev -- zsh
# inside the wrapped shell:
aws sts get-caller-identity                # uses [default] (dev)
aws s3 ls --profile prod                   # triggers JIT approval dialog / garm ui
AWS_PROFILE=prod terraform plan            # Terraform provider "aws" & backend "s3"

# Fetch credential_process JSON directly
garm cred aws dev
```

Terraform's `provider "aws"` and `backend "s3"` read `AWS_CONFIG_FILE` and `AWS_SDK_LOAD_CONFIG=1` automatically — no extra Terraform configuration is required.

---

## 5. Troubleshooting

- **`NoCredentials` / `Unable to locate credentials`:** No default profile was set for the session (`rules:` didn't match or `--profile` wasn't passed). Pass `--profile <name>` on `garm run` or specify `AWS_PROFILE=<name>` / `--profile <name>` on the `aws` command.
- **`cred_error` on expired SSO token:** Check `garm status` to see expired SSO sessions and run `aws sso login --profile <host-profile>` on the host (outside `garm run`). `garmd` picks up the refreshed cache automatically.
- **`denied` in audit log (`garm logs -f`):** Either the profile is not granted to the session (`garm grant <session> aws:<profile> 1h`), the session is paused (`garm resume <session>`), or the upstream credential matches `aws.deny_credentials`.
