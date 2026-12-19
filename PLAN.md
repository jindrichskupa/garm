# Plán: `garm` — Per-Agent Cloud Credential Broker (v0.1: AWS / `credsd`, připraveno na GCP & Azure)

## 1. Zjištění z Fáze 0 (lokální prostředí)

Z kontroly lokálního stroje (`go1.27.4 darwin/arm64`, `/usr/local/bin/creds`, `/usr/local/bin/credsd`, `~/.claude/settings.json`):

1. **`creds get` má 3 funkce ideální pro `garm`:**
   - `--agentic` — označí volání v audit logu `credsd` jako agentic (nikdy neoslabuje omezení, jen přidává). `garm` ho bude posílat **vždy**.
   - `--account <ACCOUNT> --role <ROLE>` — přes jediné `aws-idc-sso` přihlášení v `credsd` umí `garm` vydávat credentials pro libovolné povolené účty a role.
   - `--policy <POLICY>` — umožňuje zúžit každý fetch inline IAM session policy (např. explicitní `Deny` na `secretsmanager:GetSecretValue`, `kms:Decrypt`, zápisy).
   - `creds list --format json` — `garm ui` může živě zobrazovat stav SSO sessions a upozornit na expiraci (`needs creds login`).
2. **Claude Code sandbox (`"sandbox": { "enabled": true }`):**
   - `garm` bude na agent plane podporovat **oba transporty** nad stejným `http.Handler`em (5 řádků v Go):
     - **Agent Unix socket** (`~/.local/state/garm/agent.sock`) — v Claude Code lze povolit výhradně tenhle jeden socket (`sandbox.network.allowUnixSockets`), zatímco `credsd` socket i `garm` `admin.sock` zůstávají zcela blokované.
     - **Volitelný HTTP loopback** (`127.0.0.1:17492`) — pro nástroje / kontejnery / budoucí Azure `IDENTITY_ENDPOINT`.

---

## 2. Architektura (jeden tool, provider interface)

```mermaid
flowchart LR
  subgraph Sandbox["Agent Sandbox (Claude Code / agy)"]
    CLI["aws CLI / terraform"]
    GCRED["garm cred aws &lt;profile&gt;"]
    CFG["AWS_CONFIG_FILE (0 secretů)"]
    CLI -->|"čte profily"| CFG
    CLI -->|"credential_process"| GCRED
  end

  subgraph Host["Host (mimo sandbox)"]
    AGENT_EP["Agent Plane\nagent.sock + 127.0.0.1:17492\nGET /v1/{provider}/{profile}"]
    ADMIN_EP["Admin Plane\n~/.local/state/garm/admin.sock (0600)"]
    CORE["garmd\n(sessions, allowlists, TTL, ask queue, cache, audit)"]
    AWS_P["Provider: aws\n(credsd --agentic / aws-cli)"]
    FUT_P["Budoucí: gcp / azure"]
    UI["garm ui (Bubble Tea TUI) / CLI"]
    RUN["garm run (wrapper)"]

    AGENT_EP --> CORE
    ADMIN_EP --> CORE
    CORE --> AWS_P
    CORE -.-> FUT_P
    UI --> ADMIN_EP
    RUN --> ADMIN_EP
  end

  GCRED -->|"GET /v1/aws/{profile}\nAuthorization: $GARM_TOKEN"| AGENT_EP
  RUN -.->|"spustí agenta s\nGARM_TOKEN + AWS_CONFIG_FILE"| Sandbox
```

### Rozdělení na providery (iterativně)
- **v0.1 (teď):** pouze `internal/provider/aws` (`credsd` + fallback `aws-cli`).
- **v0.2+ (později bez přepisování):**
  - `internal/provider/azure` — `IDENTITY_ENDPOINT=http://127.0.0.1:17492/v1/azure/{profile}` + `IDENTITY_HEADER=$GARM_TOKEN`
  - `internal/provider/gcp` — `GOOGLE_APPLICATION_CREDENTIALS` s `"type": "executable"` volající `garm cred gcp <profile>` → `gcloud auth print-access-token --impersonate-service-account=...`

---

## 3. Konfigurace (`~/.config/garm/config.yaml`)

```yaml
agent_socket: "~/.local/state/garm/agent.sock"
agent_http: "127.0.0.1:17492"       # "" pro vypnutí TCP listeneru
admin_socket: "~/.local/state/garm/admin.sock"

default_policy: "deny"              # deny | ask | allow
ask_timeout: "45s"

aws:
  # Globální tvrdá pojistka — garm nikdy nepožádá o tyto credsd credentials
  deny_credentials:
    - "*-sso"
    - "*-admin"
    - "*-write"

  # Mapa virtuálních profilů (které vidí agent/Terraform) → credsd parametry
  profiles:
    scroll:
      credential: "scroll-agent"
      region: "eu-west-1"
      max_ttl: "2h"
    shared:
      credential: "org-ro-sso"
      account: "111122223333"
      role: "AgentReadOnly"
      region: "eu-west-1"
      max_ttl: "2h"
    prod:
      credential: "prod-ro"
      region: "eu-west-1"
      policy: "ask"                 # vždy vyžádá JIT potvrzení v UI
      max_ttl: "30m"
      session_policy_file: "~/.config/garm/policies/deny-secrets.json"

# Volitelná pravidla podle pracovního adresáře (podobně jako DICTATOR_CUSTOMERS)
rules:
  - match: "~/Src/gitlab.company.cz/infra/*"
    aws:
      default_profile: "scroll"
      allow: ["scroll", "shared"]
      ask: ["prod"]
```

---

## 4. Struktura repa `github.com/jindrichskupa/garm`

```text
garm/
├── cmd/garm/                  # CLI entrypoint (serve, run, cred, ui, ls, grant, revoke, pause, logs)
├── internal/
│   ├── config/                # YAML config, deny_credentials guard, path rules
│   ├── session/               # Registr agentů, SHA-256 tokeny, per-profile policy & TTL, PID reaper
│   ├── provider/
│   │   ├── provider.go        # Společné rozhraní Provider (Get, ListStatus)
│   │   └── aws/               # credsd (--agentic, --account/--role, --policy) + aws-cli + singleflight cache
│   ├── server/                # Agent HTTP/Unix server (/v1/{provider}/{profile}) + Admin Unix API
│   └── ui/                    # Bubble Tea TUI (sessions, pending ask queue, checkboxes, audit log)
├── .github/workflows/         # test.yml + release.yml (GoReleaser → jindrichskupa/homebrew-tap)
├── .goreleaser.yaml
└── README.md
```

---

## 5. Fázovaný plán realizace

### Fáze 1 — MVP jádro (AWS / `credsd`)
1. Založit Go repo `garm` (`go 1.27`), rozhraní `Provider` + `aws` provider (`creds get --agentic`, `--account`/`--role`, `--policy`, singleflight cache podle `Expiration`).
2. `garm serve` (agent plane na `agent.sock` + `127.0.0.1:17492`, admin plane na `admin.sock`, PID reaper).
3. `garm run` (mintne session token, vygeneruje per-session `AWS_CONFIG_FILE` bez secretů, unsetne všechny `AWS_*`, uklidí po sobě v `trap`/signal handleru).
4. `garm cred aws <profile>` (čte `GARM_TOKEN` + `GARM_SOCKET`/`GARM_ADDR` z envu, tiskne `credential_process` JSON).
5. Admin CLI: `garm ls`, `garm grant <session> aws:<profile> [ttl]`, `garm revoke`, `garm pause`, `garm logs`, `garm status` (včetně `creds list --format json`).
6. Kompletní unit + integrační testy (mock `creds` binárka, ověření izolace tokenů, `deny_credentials`, TTL expirace, PID cleanup).

### Fáze 2 — JIT Approval (`ask`) + Bubble Tea TUI (`garm ui`)
1. Long-poll fronta na `/v1/aws/{profile}` v režimu `ask` + SSE/NDJSON stream událostí přes `admin.sock`.
2. `garm ui` (Bubble Tea): živý seznam agentů, přepínání profilů checkboxy, schvalování čekajících `ask` requestů (`a` allow / `1` 15m / `d` deny), kill-switch (`p` pause / `x` revoke), audit log + indikace expirovaného `creds login`.

### Fáze 3 — Ověření s Claude Code sandboxem + Distribuce
1. Otestovat naostro uvnitř Claude Code sandboxu (ověřit, že `garm cred` projde přes `agent.sock` / `127.0.0.1:17492`, zatímco `creds get --credential <admin>` a `~/.aws` selžou).
2. GoReleaser + GitHub Actions → publikace do `jindrichskupa/homebrew-tap` (s `service` blokem pro `brew services start garm`).
3. Volitelné napojení do `dictator` (automatický label + path rules při `dict new`).
