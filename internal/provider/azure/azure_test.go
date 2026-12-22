package azure

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/provider"
)

func writeMockAZ(t *testing.T, dir, logFile, countFile string, expUnix int64, showJSON string, showExit int) string {
	t.Helper()
	bin := filepath.Join(dir, "mock-az")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
echo "$@" >> %q
if [ "$1" = "account" ] && [ "$2" = "show" ]; then
  if [ %d -ne 0 ]; then
    echo "Please run 'az login' to setup account." >&2
    exit %d
  fi
  cat <<'EOF'
%s
EOF
  exit 0
fi
res=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--resource" ]; then
    res="$arg"
  fi
  prev="$arg"
done
n=0
if [ -f %q ]; then
  n=$(cat %q)
fi
n=$((n + 1))
echo "$n" > %q
sleep 0.05
cat <<EOF
{
  "accessToken": "eyJ.mock-${n}-${res}",
  "expiresOn": "2026-12-22 21:00:00.000000",
  "expires_on": %d,
  "subscription": "11111111-2222-3333-4444-555555555555",
  "tenant": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  "tokenType": "Bearer"
}
EOF
`, logFile, showExit, showExit, showJSON, countFile, countFile, countFile, expUnix)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatalf("write mock az: %v", err)
	}
	return bin
}

func TestAZFlagsResourceCacheSingleflightAndGuards(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "args.log")
	countFile := filepath.Join(dir, "count.txt")
	now := time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC)
	expUnix := now.Add(30 * time.Minute).Unix()
	mockBin := writeMockAZ(t, dir, logFile, countFile, expUnix,
		`{"id":"1111","name":"Dev Sub","tenantId":"aaaa","user":{"name":"dev@example.com"}}`, 0)

	p := New(config.AzureConfig{
		AZBin:             mockBin,
		DenySubscriptions: []string{"*-prod-root"},
		DenyTenants:       []string{"blocked-tenant-*"},
		Profiles: map[string]config.AzureProfile{
			"dev": {
				Subscription: "11111111-2222-3333-4444-555555555555",
				Tenant:       "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
				AllowedResources: []string{
					"https://management.azure.com",
					"https://storage.azure.com",
				},
			},
			"blocked_sub": {
				Subscription: "0000-prod-root",
			},
			"blocked_tenant": {
				Tenant: "blocked-tenant-99",
			},
		},
	})
	p.now = func() time.Time { return now }

	// 1. Hard guards reject denied subscription, denied tenant, and disallowed resource BEFORE running az.
	if _, err := p.Get(context.Background(), "blocked_sub"); !errors.Is(err, provider.ErrCredentialDenied) {
		t.Fatalf("expected ErrCredentialDenied for blocked_sub, got %v", err)
	}
	if _, err := p.Get(context.Background(), "blocked_tenant"); !errors.Is(err, provider.ErrCredentialDenied) {
		t.Fatalf("expected ErrCredentialDenied for blocked_tenant, got %v", err)
	}
	if _, err := p.GetWithResource(context.Background(), "dev", "https://vault.azure.net"); !errors.Is(err, provider.ErrCredentialDenied) {
		t.Fatalf("expected ErrCredentialDenied for disallowed Key Vault resource, got %v", err)
	}
	if _, err := os.Stat(countFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("mock az must not execute for denied subscription, tenant, or resource")
	}

	// 2. Concurrent fetches for default ARM resource coalesce via singleflight to 1 invocation.
	var wg sync.WaitGroup
	creds := make([]*provider.Credential, 8)
	errs := make([]error, 8)
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			creds[idx], errs[idx] = p.Get(context.Background(), "dev")
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d failed: %v", i, err)
		}
		if creds[i].AccessToken != "eyJ.mock-1-https://management.azure.com/" ||
			creds[i].ExpiresOn != strconv.FormatInt(expUnix, 10) ||
			creds[i].TokenType != "Bearer" {
			t.Fatalf("caller %d unexpected cred: %+v", i, creds[i])
		}
	}

	countRaw, err := os.ReadFile(countFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(countRaw)) != "1" {
		t.Fatalf("expected 1 az invocation via singleflight, got %s", string(countRaw))
	}

	// 3. Different resource (Storage for Terraform azurerm backend) fetches separately (count == 2).
	stor, err := p.GetWithResource(context.Background(), "dev", "https://storage.azure.com/.default")
	if err != nil {
		t.Fatalf("storage GetWithResource failed: %v", err)
	}
	if stor.AccessToken != "eyJ.mock-2-https://storage.azure.com" {
		t.Fatalf("unexpected storage token: %+v", stor)
	}

	// 4. Subsequent ARM fetch within TTL hits cache (still count == 2) with updated expires_in.
	now = now.Add(10 * time.Minute)
	c2, err := p.Get(context.Background(), "dev")
	if err != nil {
		t.Fatal(err)
	}
	if c2.AccessToken != "eyJ.mock-1-https://management.azure.com/" || c2.ExpiresIn != 1200 {
		t.Fatalf("expected cached ARM token with 1200s left, got %+v", c2)
	}

	argsRaw, _ := os.ReadFile(logFile)
	argsText := string(argsRaw)
	for _, want := range []string{
		"--subscription 11111111-2222-3333-4444-555555555555",
		"--tenant aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		"--resource https://management.azure.com/",
		"--resource https://storage.azure.com",
	} {
		if !strings.Contains(argsText, want) {
			t.Fatalf("expected args log to contain %q:\n%s", want, argsText)
		}
	}
}

func TestAZListStatus(t *testing.T) {
	// Empty profiles -> nil status (no noisy warning for AWS/GCP-only users).
	pEmpty := New(config.AzureConfig{AZBin: "/nonexistent-az"})
	items, err := pEmpty.ListStatus(context.Background())
	if err != nil || len(items) != 0 {
		t.Fatalf("expected nil status when no Azure profiles configured, got %v (%v)", items, err)
	}

	dir := t.TempDir()
	mockOK := writeMockAZ(t, dir, filepath.Join(dir, "a.log"), filepath.Join(dir, "a.cnt"), 2000000000,
		`{"id":"1111","name":"Dev Sub","tenantId":"aaaa","user":{"name":"dev@example.com"}}`, 0)
	pOK := New(config.AzureConfig{
		AZBin:    mockOK,
		Profiles: map[string]config.AzureProfile{"dev": {Subscription: "1111"}},
	})
	items, err = pOK.ListStatus(context.Background())
	if err != nil || len(items) != 1 || items[0].State != "valid" || items[0].Name != "Dev Sub" {
		t.Fatalf("unexpected active status: %+v (%v)", items, err)
	}

	dir2 := t.TempDir()
	mockOut := writeMockAZ(t, dir2, filepath.Join(dir2, "b.log"), filepath.Join(dir2, "b.cnt"), 2000000000, "", 1)
	pOut := New(config.AzureConfig{
		AZBin:    mockOut,
		Profiles: map[string]config.AzureProfile{"dev": {Subscription: "1111"}},
	})
	items, err = pOut.ListStatus(context.Background())
	if err != nil || len(items) != 1 || items[0].State != "needs_login" {
		t.Fatalf("expected needs_login status, got %+v (%v)", items, err)
	}
}
