package gcp

import (
	"context"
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

func writeMockGCloud(t *testing.T, dir, logFile, countFile, authListJSON string) string {
	t.Helper()
	bin := filepath.Join(dir, "mock-gcloud")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
echo "$@" >> %q
if [ "$1" = "auth" ] && [ "$2" = "list" ]; then
  cat <<'EOF'
%s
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
echo "ya29.mock-token-${n}"
`, logFile, authListJSON, countFile, countFile, countFile)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatalf("write mock gcloud: %v", err)
	}
	return bin
}

func TestGCloudFlagsSingleflightCacheAndDenyGuards(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "args.log")
	countFile := filepath.Join(dir, "count.txt")
	mockBin := writeMockGCloud(t, dir, logFile, countFile, `[{"account":"dev@example.com","status":"ACTIVE"}]`)

	now := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)

	p := New(config.GCPConfig{
		GCloudBin:           mockBin,
		DenyProjects:        []string{"*-prod-root"},
		DenyServiceAccounts: []string{"*owner@*"},
		Profiles: map[string]config.GCPProfile{
			"dev": {
				Project:                   "acme-dev-123",
				Account:                   "dev@example.com",
				ImpersonateServiceAccount: "agent-ro@acme-dev-123.iam.gserviceaccount.com",
				Scopes:                    []string{"https://www.googleapis.com/auth/cloud-platform"},
				Lifetime:                  config.Duration{Duration: 30 * time.Minute},
			},
			"blocked_proj": {
				Project: "acme-prod-root",
			},
			"blocked_sa": {
				Project:                   "acme-dev-123",
				ImpersonateServiceAccount: "org-owner@acme-dev-123.iam.gserviceaccount.com",
			},
		},
	})
	p.now = func() time.Time { return now }

	// 1. Hard guards reject before invoking gcloud.
	if _, err := p.Get(context.Background(), "blocked_proj"); !errors.Is(err, provider.ErrCredentialDenied) {
		t.Fatalf("expected ErrCredentialDenied for blocked_proj, got %v", err)
	}
	if _, err := p.Get(context.Background(), "blocked_sa"); !errors.Is(err, provider.ErrCredentialDenied) {
		t.Fatalf("expected ErrCredentialDenied for blocked_sa, got %v", err)
	}
	if _, err := os.Stat(countFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("mock gcloud must not execute for denied project or service account")
	}

	// 2. Concurrent fetches coalesce via singleflight into 1 invocation.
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
		if creds[i].AccessToken != "ya29.mock-token-1" || creds[i].TokenType != "Bearer" {
			t.Fatalf("caller %d got unexpected cred: %+v", i, creds[i])
		}
	}
	countRaw, err := os.ReadFile(countFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(countRaw)) != "1" {
		t.Fatalf("expected 1 gcloud invocation via singleflight, got %s", string(countRaw))
	}

	argsRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	argsLine := strings.TrimSpace(string(argsRaw))
	for _, want := range []string{
		"auth print-access-token --quiet",
		"--account dev@example.com",
		"--project acme-dev-123",
		"--impersonate-service-account agent-ro@acme-dev-123.iam.gserviceaccount.com",
		"--lifetime 1800s",
		"--scopes https://www.googleapis.com/auth/cloud-platform",
	} {
		if !strings.Contains(argsLine, want) {
			t.Fatalf("expected args %q to contain %q", argsLine, want)
		}
	}

	// 3. Cache hit recomputes remaining expires_in accurately.
	now = now.Add(10 * time.Minute)
	c2, err := p.Get(context.Background(), "dev")
	if err != nil {
		t.Fatal(err)
	}
	if c2.AccessToken != "ya29.mock-token-1" || c2.ExpiresIn != 1200 {
		t.Fatalf("expected cached token with 1200s remaining, got %+v", c2)
	}

	// 4. Inside refresh buffer (27m of 30m), refreshes to token-2.
	now = now.Add(17 * time.Minute)
	c3, err := p.Get(context.Background(), "dev")
	if err != nil {
		t.Fatal(err)
	}
	if c3.AccessToken != "ya29.mock-token-2" {
		t.Fatalf("expected refreshed token-2, got %+v", c3)
	}
}

func TestGCloudListStatus(t *testing.T) {
	// Empty profiles -> nil status (no noisy error for AWS-only users).
	pEmpty := New(config.GCPConfig{GCloudBin: "/nonexistent-gcloud"})
	items, err := pEmpty.ListStatus(context.Background())
	if err != nil || len(items) != 0 {
		t.Fatalf("expected nil status when no GCP profiles configured, got %v (%v)", items, err)
	}

	dir := t.TempDir()
	mockActive := writeMockGCloud(t, dir, filepath.Join(dir, "a.log"), filepath.Join(dir, "a.cnt"),
		`[{"account":"dev@example.com","status":"ACTIVE"}]`)
	pActive := New(config.GCPConfig{
		GCloudBin: mockActive,
		Profiles:  map[string]config.GCPProfile{"dev": {Project: "p1"}},
	})
	items, err = pActive.ListStatus(context.Background())
	if err != nil || len(items) != 1 || items[0].State != "valid" || items[0].Name != "dev@example.com" {
		t.Fatalf("unexpected active status: %+v (%v)", items, err)
	}

	dir2 := t.TempDir()
	mockLoggedOut := writeMockGCloud(t, dir2, filepath.Join(dir2, "b.log"), filepath.Join(dir2, "b.cnt"), `[]`)
	pOut := New(config.GCPConfig{
		GCloudBin: mockLoggedOut,
		Profiles:  map[string]config.GCPProfile{"dev": {Project: "p1"}},
	})
	items, err = pOut.ListStatus(context.Background())
	if err != nil || len(items) != 1 || items[0].State != "needs_login" {
		t.Fatalf("expected needs_login status, got %+v (%v)", items, err)
	}
}
