package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseDefaultsAndExplicitEmptyHTTP(t *testing.T) {
	cfg, err := Parse([]byte(`
aws:
  profiles:
    dev:
      credential: "dev-agent"
      region: "eu-west-1"
      max_ttl: "2h"
`))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.AgentHTTP != "127.0.0.1:17492" {
		t.Fatalf("expected default agent_http 127.0.0.1:17492, got %q", cfg.AgentHTTP)
	}
	if cfg.DefaultPolicy != PolicyDeny {
		t.Fatalf("expected default policy deny, got %q", cfg.DefaultPolicy)
	}
	if cfg.AskTimeout.Duration != 45*time.Second {
		t.Fatalf("expected default ask_timeout 45s, got %v", cfg.AskTimeout.Duration)
	}
	if cfg.AWS.Profiles["dev"].MaxTTL.Duration != 2*time.Hour {
		t.Fatalf("expected max_ttl 2h, got %v", cfg.AWS.Profiles["dev"].MaxTTL.Duration)
	}

	// Explicit empty agent_http disables TCP listener.
	cfgNoTCP, err := Parse([]byte(`agent_http: ""`))
	if err != nil {
		t.Fatalf("Parse with empty agent_http failed: %v", err)
	}
	if cfgNoTCP.AgentHTTP != "" {
		t.Fatalf("expected empty agent_http, got %q", cfgNoTCP.AgentHTTP)
	}

	// aws_profile alias maps to Credential for aws-cli backend.
	cfgAWSCLI, err := Parse([]byte(`
aws:
  backend: "aws-cli"
  profiles:
    dev:
      aws_profile: "my-dev"
      region: "eu-west-1"
`))
	if err != nil {
		t.Fatalf("Parse aws-cli config failed: %v", err)
	}
	if cfgAWSCLI.AWS.Profiles["dev"].Credential != "my-dev" {
		t.Fatalf("expected aws_profile alias to populate Credential, got %q", cfgAWSCLI.AWS.Profiles["dev"].Credential)
	}
}

func TestDenyCredentialsAndWarnings(t *testing.T) {
	cfg, err := Parse([]byte(`
aws:
  deny_credentials:
    - "*-admin"
    - "*-write"
  profiles:
    safe:
      credential: "scroll-agent"
    unsafe:
      credential: "prod-admin"
`))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.AWS.IsCredentialDenied("scroll-agent") {
		t.Fatal("scroll-agent should not be denied")
	}
	if !cfg.AWS.IsCredentialDenied("prod-admin") {
		t.Fatal("prod-admin should be denied")
	}
	if !cfg.AWS.IsCredentialDenied("staging-write") {
		t.Fatal("staging-write should be denied")
	}
	warnings := cfg.Warnings()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "prod-admin") {
		t.Fatalf("expected 1 warning mentioning prod-admin, got %v", warnings)
	}
}

func TestValidateErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "invalid default policy",
			yaml: `default_policy: "maybe"`,
		},
		{
			name: "missing credential",
			yaml: "aws:\n  profiles:\n    p:\n      region: eu-west-1\n",
		},
		{
			name: "account without role",
			yaml: "aws:\n  profiles:\n    p:\n      credential: sso\n      account: \"111122223333\"\n",
		},
		{
			name: "both inline and file session policy",
			yaml: "aws:\n  profiles:\n    p:\n      credential: c\n      session_policy: '{}'\n      session_policy_file: /tmp/p.json\n",
		},
		{
			name: "invalid deny glob",
			yaml: "aws:\n  deny_credentials: ['[']\n",
		},
		{
			name: "invalid notifications mode",
			yaml: "notifications:\n  mode: \"popup\"\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestMatchRules(t *testing.T) {
	base := t.TempDir()
	cfg, err := Parse([]byte(`
rules:
  - match: "` + filepath.Join(base, "infra", "*") + `"
    aws:
      default_profile: "scroll"
      allow: ["scroll", "shared"]
      ask: ["prod"]
  - match: "` + filepath.Join(base, "infra", "payments", "**") + `"
    aws:
      default_profile: "payments"
      allow: ["payments"]
`))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	r1 := cfg.MatchRules(filepath.Join(base, "infra", "networking"))
	if r1.DefaultProfile != "scroll" {
		t.Fatalf("expected default_profile scroll, got %q", r1.DefaultProfile)
	}
	if len(r1.Allow) != 2 || len(r1.Ask) != 1 {
		t.Fatalf("unexpected rule match: %+v", r1)
	}

	r2 := cfg.MatchRules(filepath.Join(base, "infra", "payments", "terraform", "eu"))
	if r2.DefaultProfile != "payments" {
		t.Fatalf("expected merged default_profile payments, got %q", r2.DefaultProfile)
	}
	if len(r2.Allow) != 3 {
		t.Fatalf("expected 3 merged allow profiles, got %v", r2.Allow)
	}

	r3 := cfg.MatchRules(filepath.Join(base, "other"))
	if r3.DefaultProfile != "" || len(r3.Allow) != 0 {
		t.Fatalf("expected empty rule for unrelated dir, got %+v", r3)
	}
}
