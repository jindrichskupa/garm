package notify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/session"
)

func TestNotifyCustomCommandAndDisable(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "notified.txt")

	ask := session.PendingAsk{
		ID:        "ask_1234",
		SessionID: "ses_abcd",
		Label:     "acme-42",
		Provider:  "aws",
		Profile:   "omnetic",
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(45 * time.Second),
	}

	// Disabled notifier must not execute command.
	disabled := false
	nOff := New(config.NotificationsConfig{
		Enabled: &disabled,
		Command: fmt.Sprintf("echo fired > %q", outFile),
	}, nil)
	if err := nOff.NotifyAsk(context.Background(), ask); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(outFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("disabled notifier should not run command")
	}

	// Enabled custom command receives all GARM_ASK_* env vars.
	enabled := true
	nOn := New(config.NotificationsConfig{
		Enabled: &enabled,
		Command: fmt.Sprintf(`printf "%%s|%%s|%%s\n" "$GARM_ASK_ID" "$GARM_LABEL" "$GARM_TARGET" > %q`, outFile),
	}, nil)
	if err := nOn.NotifyAsk(context.Background(), ask); err != nil {
		t.Fatalf("NotifyAsk failed: %v", err)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != "ask_1234|acme-42|aws:omnetic" {
		t.Fatalf("unexpected notification output: %q", string(raw))
	}
}

func TestNotifyDarwinPrefersOsascriptAndFallsBackToTerminalNotifier(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "args.log")
	mockBin := filepath.Join(dir, "mock-notifier")
	if err := os.WriteFile(mockBin, []byte(fmt.Sprintf("#!/bin/sh\necho \"$@\" >> %q\n", logFile)), 0o755); err != nil {
		t.Fatal(err)
	}
	failBin := filepath.Join(dir, "fail-osascript")
	if err := os.WriteFile(failBin, []byte("#!/bin/sh\necho denied >&2\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	ask := session.PendingAsk{
		ID:        "ask_99",
		Label:     "zkouska3",
		Provider:  "aws",
		Profile:   "omnetic",
		ExpiresAt: time.Now().UTC().Add(30 * time.Second),
	}

	// 1. osascript primary path.
	enabled := true
	n := New(config.NotificationsConfig{Enabled: &enabled, Sound: "Glass"}, nil)
	n.goos = "darwin"
	n.lookPath = func(name string) (string, error) {
		if name == "osascript" {
			return mockBin, nil
		}
		return "", errors.New("not found")
	}
	if err := n.NotifyAsk(context.Background(), ask); err != nil {
		t.Fatalf("osascript path failed: %v", err)
	}

	// 2. When osascript fails, falls back to terminal-notifier.
	n.lookPath = func(name string) (string, error) {
		switch name {
		case "osascript":
			return failBin, nil
		case "terminal-notifier":
			return mockBin, nil
		default:
			return "", errors.New("not found")
		}
	}
	if err := n.NotifyAsk(context.Background(), ask); err != nil {
		t.Fatalf("terminal-notifier fallback failed: %v", err)
	}

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 invocations, got %d:\n%s", len(lines), string(raw))
	}
	if !strings.Contains(lines[0], "on run argv") || !strings.Contains(lines[0], "zkouska3 → aws:omnetic") {
		t.Fatalf("unexpected osascript args: %s", lines[0])
	}
	if !strings.Contains(lines[1], "-group garm-ask_99") || !strings.Contains(lines[1], "-sound Glass") {
		t.Fatalf("unexpected terminal-notifier args: %s", lines[1])
	}
}

func TestNotifyDarwinInteractiveDialog(t *testing.T) {
	dir := t.TempDir()
	choiceFile := filepath.Join(dir, "choice.txt")
	mockOsascript := filepath.Join(dir, "mock-osascript")
	script := fmt.Sprintf("#!/bin/sh\ncat %q\n", choiceFile)
	if err := os.WriteFile(mockOsascript, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	enabled := true
	n := New(config.NotificationsConfig{Enabled: &enabled, Mode: "dialog"}, nil)
	n.goos = "darwin"
	n.lookPath = func(name string) (string, error) {
		if name == "osascript" {
			return mockOsascript, nil
		}
		return "", errors.New("not found")
	}

	type call struct {
		id  string
		dec session.AskDecision
		ttl time.Duration
	}
	var calls []call
	n.SetAskResolver(func(askID string, decision session.AskDecision, ttl time.Duration) error {
		calls = append(calls, call{id: askID, dec: decision, ttl: ttl})
		return nil
	})

	ask := session.PendingAsk{
		ID:        "ask_dlg",
		Label:     "acme-1",
		Provider:  "aws",
		Profile:   "prod",
		ExpiresAt: time.Now().UTC().Add(30 * time.Second),
	}

	cases := []struct {
		choice   string
		wantCall *call
	}{
		{"Allow 15m", &call{id: "ask_dlg", dec: session.AskAllow, ttl: 15 * time.Minute}},
		{"Allow", &call{id: "ask_dlg", dec: session.AskAllow, ttl: 0}},
		{"Deny", &call{id: "ask_dlg", dec: session.AskDeny, ttl: 0}},
		{"timeout", nil},
	}

	for _, tc := range cases {
		calls = nil
		if err := os.WriteFile(choiceFile, []byte(tc.choice+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := n.NotifyAsk(context.Background(), ask); err != nil {
			t.Fatalf("choice %q failed: %v", tc.choice, err)
		}
		if tc.wantCall == nil {
			if len(calls) != 0 {
				t.Fatalf("choice %q should not resolve ask, got %+v", tc.choice, calls)
			}
			continue
		}
		if len(calls) != 1 || calls[0] != *tc.wantCall {
			t.Fatalf("choice %q: want %+v, got %+v", tc.choice, *tc.wantCall, calls)
		}
	}
}

func TestNotifyLoginExpiredAndRateLimit(t *testing.T) {
	if !IsLoginExpiredError(errors.New("Error loading SSO Token: Token for https://eag.awsapps.com/start does not exist")) {
		t.Fatal("expected SSO token error to be detected")
	}
	if !IsLoginExpiredError(errors.New("The SSO session associated with this profile has expired")) {
		t.Fatal("expected SSO session expired error to be detected")
	}
	if IsLoginExpiredError(errors.New("access denied: default policy")) {
		t.Fatal("unrelated error should not match login expired")
	}

	cfg, err := config.Parse([]byte(`
aws:
  backend: "aws-cli"
  profiles:
    omnetic:
      aws_profile: "eag-omnetic-ro-sso"
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := LoginHint(cfg, "aws", "omnetic"); got != "aws sso login --profile eag-omnetic-ro-sso" {
		t.Fatalf("unexpected LoginHint: %q", got)
	}

	dir := t.TempDir()
	logFile := filepath.Join(dir, "login.log")
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	enabled := true
	n := New(config.NotificationsConfig{
		Enabled: &enabled,
		Command: fmt.Sprintf(`printf "%%s|%%s\n" "$GARM_EVENT" "$GARM_LOGIN_CMD" >> %q`, logFile),
	}, nil)
	n.now = func() time.Time { return now }

	// First call notifies; immediate retry within cooldown is suppressed; after cooldown notifies again.
	if err := n.NotifyLoginExpired(context.Background(), "acme-1", "aws", "omnetic", "aws sso login --profile eag-omnetic-ro-sso"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Second)
	if err := n.NotifyLoginExpired(context.Background(), "acme-1", "aws", "omnetic", "aws sso login --profile eag-omnetic-ro-sso"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if err := n.NotifyLoginExpired(context.Background(), "acme-1", "aws", "omnetic", "aws sso login --profile eag-omnetic-ro-sso"); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected exactly 2 rate-limited notifications, got %d:\n%s", len(lines), string(raw))
	}
	if lines[0] != "login_expired|aws sso login --profile eag-omnetic-ro-sso" {
		t.Fatalf("unexpected notification payload: %q", lines[0])
	}
}
