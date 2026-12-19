package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/provider"
)

func writeMockCreds(t *testing.T, dir, logFile, countFile, exp string) string {
	t.Helper()
	bin := filepath.Join(dir, "mock-creds")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
echo "$@" >> %q
if [ "$1" = "list" ]; then
  cat <<'EOF'
[
  {"name": "scroll-agent", "kind": "aws-role", "state": "valid", "expires_at": "2099-01-01T00:00:00Z"},
  {"name": "org-sso", "kind": "aws-idc-sso", "needs_login": true}
]
EOF
  exit 0
fi
n=0
if [ -f %q ]; then
  n=$(cat %q)
fi
n=$((n + 1))
echo "$n" > %q
sleep 0.05
cat <<EOF
{
  "Version": 1,
  "AccessKeyId": "ASIAEXAMPLE00000000${n}",
  "SecretAccessKey": "secret-key-${n}",
  "SessionToken": "session-token-${n}",
  "Expiration": "%s"
}
EOF
`, logFile, countFile, countFile, countFile, exp)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatalf("write mock creds: %v", err)
	}
	return bin
}

func TestCredsdFlagsSingleflightCacheAndDenyGuard(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "args.log")
	countFile := filepath.Join(dir, "count.txt")
	policyFile := filepath.Join(dir, "deny-secrets.json")
	if err := os.WriteFile(policyFile, []byte(`{"Version":"2012-10-17","Statement":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	exp := now.Add(30 * time.Minute).Format(time.RFC3339)
	mockBin := writeMockCreds(t, dir, logFile, countFile, exp)

	p := New(config.AWSConfig{
		Backend:         "credsd",
		CredsBin:        mockBin,
		CredsSocket:     "/tmp/custom-credsd.sock",
		DenyCredentials: []string{"*-admin", "*-write"},
		Profiles: map[string]config.AWSProfile{
			"shared": {
				Credential:        "org-ro",
				Account:           "111122223333",
				Role:              "AgentReadOnly",
				Region:            "eu-west-1",
				SessionPolicyFile: policyFile,
			},
			"forbidden": {
				Credential: "prod-admin",
			},
		},
	})
	p.now = func() time.Time { return now }

	// 1. Hard guard: deny_credentials must reject WITHOUT invoking creds.
	if _, err := p.Get(context.Background(), "forbidden"); !errors.Is(err, provider.ErrCredentialDenied) {
		t.Fatalf("expected ErrCredentialDenied, got %v", err)
	}
	if _, err := os.Stat(countFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mock creds should not have been executed for denied credential")
	}

	// 2. Concurrent fetches must coalesce via singleflight to a single invocation.
	var wg sync.WaitGroup
	creds := make([]*provider.Credential, 8)
	errs := make([]error, 8)
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			creds[idx], errs[idx] = p.Get(context.Background(), "shared")
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d failed: %v", i, err)
		}
		if creds[i].AccessKeyID != "ASIAEXAMPLE000000001" {
			t.Fatalf("caller %d got unexpected key %q", i, creds[i].AccessKeyID)
		}
	}

	countBytes, err := os.ReadFile(countFile)
	if err != nil {
		t.Fatalf("read count file: %v", err)
	}
	if strings.TrimSpace(string(countBytes)) != "1" {
		t.Fatalf("expected exactly 1 creds invocation due to singleflight, got %s", string(countBytes))
	}

	// Verify exact CLI flags including --agentic, --account, --role, --policy, --socket.
	argsLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	argsLine := strings.TrimSpace(string(argsLog))
	for _, expected := range []string{
		"get",
		"--credential org-ro",
		"--agentic",
		"--format credential-process",
		"-q",
		"--account 111122223333",
		"--role AgentReadOnly",
		"--policy file://" + policyFile,
		"--socket /tmp/custom-credsd.sock",
	} {
		if !strings.Contains(argsLine, expected) {
			t.Fatalf("expected args %q to contain %q", argsLine, expected)
		}
	}

	// 3. Subsequent call within TTL hits cache (still count == 1).
	now = now.Add(10 * time.Minute)
	c2, err := p.Get(context.Background(), "shared")
	if err != nil {
		t.Fatalf("cached Get failed: %v", err)
	}
	if c2.AccessKeyID != "ASIAEXAMPLE000000001" {
		t.Fatalf("expected cached credential, got %q", c2.AccessKeyID)
	}

	// 4. Within refresh buffer (29m out of 30m), cache expires and refreshes (count == 2).
	now = now.Add(19 * time.Minute)
	c3, err := p.Get(context.Background(), "shared")
	if err != nil {
		t.Fatalf("refreshed Get failed: %v", err)
	}
	if c3.AccessKeyID != "ASIAEXAMPLE000000002" {
		t.Fatalf("expected refreshed credential ASIAEXAMPLE000000002, got %q", c3.AccessKeyID)
	}
}

func TestListStatus(t *testing.T) {
	dir := t.TempDir()
	mockBin := writeMockCreds(t, dir, filepath.Join(dir, "args.log"), filepath.Join(dir, "count.txt"), "2099-01-01T00:00:00Z")
	p := New(config.AWSConfig{
		Backend:  "credsd",
		CredsBin: mockBin,
	})

	items, err := p.ListStatus(context.Background())
	if err != nil {
		t.Fatalf("ListStatus failed: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 status items, got %d", len(items))
	}
	if items[0].Name != "scroll-agent" || items[0].State != "valid" {
		t.Fatalf("unexpected first item: %+v", items[0])
	}
	if items[1].Name != "org-sso" || items[1].State != "needs_login" {
		t.Fatalf("unexpected second item: %+v", items[1])
	}
}

func TestAWSCLIFallbackStaticAssumeRoleAndSSOStatus(t *testing.T) {
	dir := t.TempDir()
	ssoDir := filepath.Join(dir, "sso-cache")
	if err := os.MkdirAll(ssoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	policyFile := filepath.Join(dir, "deny.json")
	if err := os.WriteFile(policyFile, []byte(`{"Version":"2012-10-17","Statement":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	argsLog := filepath.Join(dir, "aws-args.log")

	// Expired SSO token in cache.
	if err := os.WriteFile(filepath.Join(ssoDir, "expired.json"), []byte(`{
		"startUrl": "https://org.awsapps.com/start",
		"accessToken": "tok",
		"expiresAt": "2026-01-01T00:00:00Z"
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	awsBin := filepath.Join(dir, "mock-aws")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
echo "$@" >> %q
if [ "$1" = "configure" ] && [ "$2" = "list-profiles" ]; then
  printf "static-prof\nbase-prof\n"
  exit 0
fi
if [ "$1" = "configure" ] && [ "$2" = "export-credentials" ]; then
  cat <<'EOF'
{
  "Version": 1,
  "AccessKeyId": "AKIASTATICKEY",
  "SecretAccessKey": "static-secret"
}
EOF
  exit 0
fi
if [ "$1" = "sts" ] && [ "$2" = "assume-role" ]; then
  cat <<'EOF'
{
  "Credentials": {
    "AccessKeyId": "ASIAASSUMED",
    "SecretAccessKey": "assumed-secret",
    "SessionToken": "assumed-token",
    "Expiration": "2099-01-01T00:00:00Z"
  }
}
EOF
  exit 0
fi
exit 1
`, argsLog)
	if err := os.WriteFile(awsBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	p := New(config.AWSConfig{
		Backend:        "aws-cli",
		AWSBin:         awsBin,
		AWSSSOCacheDir: ssoDir,
		Profiles: map[string]config.AWSProfile{
			"dev": {Credential: "static-prof"},
			"prod": {
				Credential:        "base-prof",
				RoleARN:           "arn:aws:iam::111122223333:role/AgentReadOnly",
				Region:            "eu-west-1",
				SessionPolicyFile: policyFile,
			},
		},
	})
	p.now = func() time.Time { return now }

	// 1. Static credentials: JSON must omit Expiration (never "0001-01-01T00:00:00Z").
	cred, err := p.Get(context.Background(), "dev")
	if err != nil {
		t.Fatalf("aws-cli static Get failed: %v", err)
	}
	if cred.AccessKeyID != "AKIASTATICKEY" {
		t.Fatalf("unexpected key %q", cred.AccessKeyID)
	}
	rawJSON, err := json.Marshal(cred)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawJSON), "Expiration") {
		t.Fatalf("static credential JSON must omit zero Expiration, got %s", string(rawJSON))
	}

	// 2. STS assume-role with session policy.
	assumed, err := p.Get(context.Background(), "prod")
	if err != nil {
		t.Fatalf("aws-cli assume-role Get failed: %v", err)
	}
	if assumed.AccessKeyID != "ASIAASSUMED" || assumed.SessionToken != "assumed-token" {
		t.Fatalf("unexpected assumed cred: %+v", assumed)
	}
	logged, _ := os.ReadFile(argsLog)
	if !strings.Contains(string(logged), "--role-arn arn:aws:iam::111122223333:role/AgentReadOnly") ||
		!strings.Contains(string(logged), "--policy") {
		t.Fatalf("expected assume-role flags in args log:\n%s", string(logged))
	}

	// 3. ListStatus detects expired SSO token + valid ~/.aws profiles.
	items, err := p.ListStatus(context.Background())
	if err != nil {
		t.Fatalf("ListStatus failed: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 status items (sso + aws-cli), got %+v", items)
	}
	if items[0].Kind != "aws-sso" || items[0].State != "needs_login" {
		t.Fatalf("expected expired sso needs_login, got %+v", items[0])
	}
	if items[1].Name != "aws-cli" || items[1].State != "valid" {
		t.Fatalf("expected valid aws-cli status, got %+v", items[1])
	}
}
