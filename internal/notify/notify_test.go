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

func TestNotifyDarwinPrefersTerminalNotifierAndFallsBackToOsascript(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "args.log")
	mockBin := filepath.Join(dir, "mock-notifier")
	if err := os.WriteFile(mockBin, []byte(fmt.Sprintf("#!/bin/sh\necho \"$@\" >> %q\n", logFile)), 0o755); err != nil {
		t.Fatal(err)
	}

	ask := session.PendingAsk{
		ID:        "ask_99",
		Label:     "zkouska3",
		Provider:  "aws",
		Profile:   "omnetic",
		ExpiresAt: time.Now().UTC().Add(30 * time.Second),
	}

	// 1. terminal-notifier path.
	enabled := true
	n := New(config.NotificationsConfig{Enabled: &enabled, Sound: "Glass"}, nil)
	n.goos = "darwin"
	n.lookPath = func(name string) (string, error) {
		if name == "terminal-notifier" {
			return mockBin, nil
		}
		return "", errors.New("not found")
	}
	if err := n.NotifyAsk(context.Background(), ask); err != nil {
		t.Fatalf("terminal-notifier path failed: %v", err)
	}

	// 2. osascript fallback path.
	n.lookPath = func(name string) (string, error) {
		if name == "osascript" {
			return mockBin, nil
		}
		return "", errors.New("not found")
	}
	if err := n.NotifyAsk(context.Background(), ask); err != nil {
		t.Fatalf("osascript fallback failed: %v", err)
	}

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 invocations, got %d:\n%s", len(lines), string(raw))
	}
	if !strings.Contains(lines[0], "-group garm-ask_99") || !strings.Contains(lines[0], "-sound Glass") {
		t.Fatalf("unexpected terminal-notifier args: %s", lines[0])
	}
	if !strings.Contains(lines[1], "on run argv") || !strings.Contains(lines[1], "zkouska3 → aws:omnetic") {
		t.Fatalf("unexpected osascript args: %s", lines[1])
	}
}
