package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jindrichskupa/garm/internal/client"
	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/provider"
	awsprov "github.com/jindrichskupa/garm/internal/provider/aws"
	azureprov "github.com/jindrichskupa/garm/internal/provider/azure"
	gcpprov "github.com/jindrichskupa/garm/internal/provider/gcp"
	"github.com/jindrichskupa/garm/internal/server"
	"github.com/jindrichskupa/garm/internal/session"
)

func TestCLIRunAndCredEndToEnd(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "garmcli-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)

	garmBin := filepath.Join(sockDir, "garm")
	build := exec.Command("go", "build", "-o", garmBin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build garm: %v\n%s", err, string(out))
	}

	mockCreds := filepath.Join(sockDir, "mock-creds")
	if err := os.WriteFile(mockCreds, []byte(`#!/bin/sh
echo '{"Version":1,"AccessKeyId":"ASIA_CLI_E2E","SecretAccessKey":"sec","SessionToken":"tok","Expiration":"2099-01-01T00:00:00Z"}'
`), 0o755); err != nil {
		t.Fatal(err)
	}

	adminSock := filepath.Join(sockDir, "admin.sock")
	agentSock := filepath.Join(sockDir, "agent.sock")
	cfgPath := filepath.Join(sockDir, "config.yaml")

	cfgYAML := fmt.Sprintf(`
agent_socket: %q
agent_http: ""
admin_socket: %q
aws:
  creds_bin: %q
  profiles:
    scroll:
      credential: "scroll-agent"
      region: "eu-west-1"
`, agentSock, adminSock, mockCreds)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	reg := provider.NewRegistry(awsprov.New(cfg.AWS))
	mgr := session.NewManager(cfg, reg)
	srv := server.New(cfg, mgr, reg)

	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx, 100*time.Millisecond); err != nil {
		cancel()
		t.Fatal(err)
	}
	defer func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()

	// Run a shell command via `garm run` that checks stripped AWS env, reads AWS_CONFIG_FILE, and runs `garm cred aws scroll`.
	cfgRecordFile := filepath.Join(sockDir, "aws_cfg_path.txt")
	cmd := exec.Command(garmBin,
		"--config", cfgPath,
		"run",
		"--label", "cli-test",
		"--allow", "scroll",
		"--profile", "scroll",
		"--",
		"sh", "-c",
		fmt.Sprintf(`set -eu
if [ -n "${AWS_ACCESS_KEY_ID:-}" ]; then echo "LEAKED_KEY"; exit 1; fi
echo "$AWS_CONFIG_FILE" > %q
grep -q "cred aws scroll" "$AWS_CONFIG_FILE"
%q cred aws scroll
`, cfgRecordFile, garmBin),
	)
	cmd.Env = append(os.Environ(), "AWS_ACCESS_KEY_ID=AKIA_SHOULD_BE_STRIPPED")

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("garm run failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "ASIA_CLI_E2E") {
		t.Fatalf("expected credential JSON in stdout, got:\n%s", string(out))
	}

	// Verify temp AWS_CONFIG_FILE was cleaned up after `garm run` exited.
	recordedPath, err := os.ReadFile(cfgRecordFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(strings.TrimSpace(string(recordedPath))); !os.IsNotExist(err) {
		t.Fatalf("expected temp AWS_CONFIG_FILE %q to be deleted after exit", string(recordedPath))
	}

	// Verify session was automatically revoked after `garm run` exited.
	admin := client.NewAdmin(adminSock)
	sessions, err := admin.ListSessions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 0 {
		t.Fatalf("expected 0 active sessions after garm run exit, got %d", len(sessions))
	}
}

func TestCLIRunGCPMetadataAndCredEndToEnd(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "garmgcp-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)

	garmBin := filepath.Join(sockDir, "garm")
	build := exec.Command("go", "build", "-o", garmBin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build garm: %v\n%s", err, string(out))
	}

	mockGCloud := filepath.Join(sockDir, "mock-gcloud")
	if err := os.WriteFile(mockGCloud, []byte(`#!/bin/sh
if [ "$1" = "auth" ] && [ "$2" = "list" ]; then
  echo '[{"account":"dev@example.com","status":"ACTIVE"}]'
  exit 0
fi
echo "ya29.gcp-e2e-token"
`), 0o755); err != nil {
		t.Fatal(err)
	}

	adminSock := filepath.Join(sockDir, "admin.sock")
	agentSock := filepath.Join(sockDir, "agent.sock")
	cfgPath := filepath.Join(sockDir, "config.yaml")

	cfgYAML := fmt.Sprintf(`
agent_socket: %q
agent_http: ""
admin_socket: %q
state_file: ""
audit_file: ""
gcp:
  gcloud_bin: %q
  profiles:
    dev:
      project: "acme-dev-123"
      impersonate_service_account: "agent-ro@acme-dev-123.iam.gserviceaccount.com"
    prod:
      project: "acme-prod-456"
`, agentSock, adminSock, mockGCloud)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	reg := provider.NewRegistry(awsprov.New(cfg.AWS), gcpprov.New(cfg.GCP))
	mgr := session.NewManager(cfg, reg)
	srv := server.New(cfg, mgr, reg)

	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx, 100*time.Millisecond); err != nil {
		cancel()
		t.Fatal(err)
	}
	defer func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()

	gcloudDirRecord := filepath.Join(sockDir, "gcloud_dir.txt")
	cmd := exec.Command(garmBin,
		"--config", cfgPath,
		"run",
		"--label", "gcp-cli-test",
		"--allow", "gcp:dev",
		"--gcp-profile", "dev",
		"--",
		"sh", "-c",
		fmt.Sprintf(`set -eu
if [ -n "${GOOGLE_APPLICATION_CREDENTIALS:-}" ]; then echo "LEAKED_GAC"; exit 1; fi
echo "$CLOUDSDK_CONFIG" > %q
test "$CLOUDSDK_CORE_PROJECT" = "acme-dev-123"
test -n "$GCE_METADATA_HOST"
test "$GCE_METADATA_HOST" = "$GCE_METADATA_ROOT"
RAW_TOK=$(%q cred gcp dev --raw)
test "$RAW_TOK" = "ya29.gcp-e2e-token"
# Verify GCE metadata server serves token to Terraform / gcloud
curl -sSf -H "Metadata-Flavor: Google" "http://${GCE_METADATA_HOST}/computeMetadata/v1/instance/service-accounts/default/token"
# Unallowed prod profile must fail
if %q cred gcp prod >/dev/null 2>&1; then echo "PROD_SHOULD_FAIL"; exit 1; fi
`, gcloudDirRecord, garmBin, garmBin),
	)
	cmd.Env = append(os.Environ(), "GOOGLE_APPLICATION_CREDENTIALS=/tmp/should-be-stripped.json")

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("garm run (GCP) failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), `"access_token":"ya29.gcp-e2e-token"`) {
		t.Fatalf("expected GCE metadata token JSON in stdout, got:\n%s", string(out))
	}

	// Verify temp CLOUDSDK_CONFIG dir was cleaned up on exit.
	recordedDir, err := os.ReadFile(gcloudDirRecord)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(strings.TrimSpace(string(recordedDir))); !os.IsNotExist(err) {
		t.Fatalf("expected temp CLOUDSDK_CONFIG dir %q to be deleted after exit", string(recordedDir))
	}
}

func TestCLIRunAzureIdentityEndpointEndToEnd(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "garmaz-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)

	garmBin := filepath.Join(sockDir, "garm")
	build := exec.Command("go", "build", "-o", garmBin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build garm: %v\n%s", err, string(out))
	}

	mockAZ := filepath.Join(sockDir, "mock-az")
	if err := os.WriteFile(mockAZ, []byte(`#!/bin/sh
res=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--resource" ]; then res="$arg"; fi
  prev="$arg"
done
cat <<EOF
{
  "accessToken": "eyJ.az-e2e-${res}",
  "expires_on": 2099999999,
  "subscription": "11111111-2222-3333-4444-555555555555",
  "tenant": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  "tokenType": "Bearer"
}
EOF
`), 0o755); err != nil {
		t.Fatal(err)
	}

	adminSock := filepath.Join(sockDir, "admin.sock")
	agentSock := filepath.Join(sockDir, "agent.sock")
	cfgPath := filepath.Join(sockDir, "config.yaml")

	cfgYAML := fmt.Sprintf(`
agent_socket: %q
agent_http: "127.0.0.1:0"
admin_socket: %q
state_file: ""
audit_file: ""
azure:
  az_bin: %q
  profiles:
    dev:
      subscription: "11111111-2222-3333-4444-555555555555"
      tenant: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
      allowed_resources:
        - "https://management.azure.com"
        - "https://storage.azure.com"
`, agentSock, adminSock, mockAZ)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	reg := provider.NewRegistry(awsprov.New(cfg.AWS), gcpprov.New(cfg.GCP), azureprov.New(cfg.Azure))
	mgr := session.NewManager(cfg, reg)
	srv := server.New(cfg, mgr, reg)

	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx, 100*time.Millisecond); err != nil {
		cancel()
		t.Fatal(err)
	}
	defer func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()

	azDirRecord := filepath.Join(sockDir, "az_dir.txt")
	cmd := exec.Command(garmBin,
		"--config", cfgPath,
		"run",
		"--label", "az-cli-test",
		"--allow", "azure:dev",
		"--azure-profile", "dev",
		"--",
		"sh", "-c",
		fmt.Sprintf(`set -eu
if [ -n "${AZURE_CLIENT_SECRET:-}" ]; then echo "LEAKED_AZ_SECRET"; exit 1; fi
echo "$AZURE_CONFIG_DIR" > %q
test "$ARM_USE_MSI" = "true"
test "$ARM_SUBSCRIPTION_ID" = "11111111-2222-3333-4444-555555555555"
# App Service MSI / DefaultAzureCredential protocol
curl -sSf -H "X-IDENTITY-HEADER: ${IDENTITY_HEADER}" "${IDENTITY_ENDPOINT}?api-version=2019-08-01&resource=https://management.azure.com/"
# Legacy MSI / Terraform backend "azurerm" protocol (Storage resource)
curl -sSf -H "Secret: ${MSI_SECRET}" "${MSI_ENDPOINT}?api-version=2017-09-01&resource=https://storage.azure.com/"
# CLI cred helper with --resource and --raw
RAW=$(%q cred azure dev --resource https://storage.azure.com/ --raw)
test "$RAW" = "eyJ.az-e2e-https://storage.azure.com/"
# Disallowed Key Vault resource must return 403
if curl -sSf -H "X-IDENTITY-HEADER: ${IDENTITY_HEADER}" "${IDENTITY_ENDPOINT}?resource=https://vault.azure.net" >/dev/null 2>&1; then
  echo "VAULT_SHOULD_FAIL"; exit 1
fi
`, azDirRecord, garmBin),
	)
	cmd.Env = append(os.Environ(), "AZURE_CLIENT_SECRET=should-be-stripped")

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("garm run (Azure) failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), `"expires_on":"2099999999"`) ||
		!strings.Contains(string(out), `eyJ.az-e2e-https://storage.azure.com/`) {
		t.Fatalf("expected Azure MSI JSON responses in stdout, got:\n%s", string(out))
	}

	// Verify temp AZURE_CONFIG_DIR was deleted after exit.
	recordedDir, err := os.ReadFile(azDirRecord)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(strings.TrimSpace(string(recordedDir))); !os.IsNotExist(err) {
		t.Fatalf("expected temp AZURE_CONFIG_DIR %q to be deleted after exit", string(recordedDir))
	}
}
