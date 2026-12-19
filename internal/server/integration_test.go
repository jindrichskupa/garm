package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jindrichskupa/garm/internal/client"
	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/provider"
	awsprov "github.com/jindrichskupa/garm/internal/provider/aws"
	"github.com/jindrichskupa/garm/internal/server"
	"github.com/jindrichskupa/garm/internal/session"
)

func setupIntegrationBroker(t *testing.T) (*server.Server, *client.AdminClient, string, string) {
	t.Helper()

	// Use short temp dir under /tmp so Unix socket paths stay well below macOS 104-byte sun_path limit.
	sockDir, err := os.MkdirTemp("/tmp", "garmtest-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	mockCreds := filepath.Join(sockDir, "creds")
	script := `#!/bin/sh
set -eu
if [ "$1" = "list" ]; then
  echo '[{"name":"scroll-agent","kind":"aws-role","state":"valid","expires_at":"2099-01-01T00:00:00Z"}]'
  exit 0
fi
cred=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--credential" ]; then
    cred="$2"
    shift 2
    continue
  fi
  shift
done
cat <<EOF
{
  "Version": 1,
  "AccessKeyId": "ASIA_${cred}",
  "SecretAccessKey": "secret_${cred}",
  "SessionToken": "token_${cred}",
  "Expiration": "2099-01-01T00:00:00Z"
}
EOF
`
	if err := os.WriteFile(mockCreds, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	adminSock := filepath.Join(sockDir, "admin.sock")
	agentSock := filepath.Join(sockDir, "agent.sock")

	cfg, err := config.Parse([]byte(fmt.Sprintf(`
agent_socket: %q
agent_http: "127.0.0.1:0"
admin_socket: %q
default_policy: "deny"
ask_timeout: "5s"
aws:
  creds_bin: %q
  deny_credentials:
    - "*-admin"
  profiles:
    scroll:
      credential: "scroll-agent"
      region: "eu-west-1"
      max_ttl: "2h"
    prod:
      credential: "prod-ro"
      region: "eu-west-1"
      policy: "ask"
      max_ttl: "30m"
    admin_blocked:
      credential: "root-admin"
      region: "eu-west-1"
`, agentSock, adminSock, mockCreds)))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}

	reg := provider.NewRegistry(awsprov.New(cfg.AWS))
	mgr := session.NewManager(cfg, reg)
	srv := server.New(cfg, mgr, reg)

	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx, 50*time.Millisecond); err != nil {
		cancel()
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	})

	return srv, client.NewAdmin(adminSock), agentSock, srv.BoundAgentHTTP()
}

func TestBrokerEndToEnd(t *testing.T) {
	_, admin, agentSock, agentHTTP := setupIntegrationBroker(t)
	ctx := context.Background()

	// 1. Check status includes credsd status and deny_credentials config warning.
	st, err := admin.Status(ctx)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if len(st.Providers) != 1 || st.Providers[0].Name != "scroll-agent" {
		t.Fatalf("unexpected provider status: %+v", st.Providers)
	}
	if len(st.Warnings) != 1 {
		t.Fatalf("expected 1 warning for admin_blocked profile, got %v", st.Warnings)
	}

	// 2. Create two isolated sessions.
	s1, err := admin.CreateSession(ctx, server.CreateSessionRequest{
		Label: "agent-a",
		Allow: []string{"scroll", "admin_blocked"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := admin.CreateSession(ctx, server.CreateSessionRequest{
		Label: "agent-b",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3. Agent A fetches scroll over Unix socket AND over HTTP loopback.
	agentAUnix := client.NewAgent(agentSock, "", s1.Token)
	raw, err := agentAUnix.FetchCredential(ctx, "aws", "scroll")
	if err != nil {
		t.Fatalf("Agent A Unix fetch failed: %v", err)
	}
	var cred provider.Credential
	if err := json.Unmarshal(raw, &cred); err != nil {
		t.Fatal(err)
	}
	if cred.AccessKeyID != "ASIA_scroll-agent" {
		t.Fatalf("unexpected AccessKeyId %q", cred.AccessKeyID)
	}

	agentAHTTP := client.NewAgent("", agentHTTP, s1.Token)
	if _, err := agentAHTTP.FetchCredential(ctx, "aws", "scroll"); err != nil {
		t.Fatalf("Agent A HTTP fetch failed: %v", err)
	}

	// 4. Hard guard blocks admin_blocked even though session explicitly allowed it!
	if _, err := agentAUnix.FetchCredential(ctx, "aws", "admin_blocked"); err == nil {
		t.Fatal("expected deny_credentials to block admin_blocked")
	} else {
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != 403 {
			t.Fatalf("expected 403 APIError, got %v", err)
		}
	}

	// 5. Agent B is isolated and denied on scroll until explicitly granted.
	agentB := client.NewAgent(agentSock, "", s2.Token)
	if _, err := agentB.FetchCredential(ctx, "aws", "scroll"); err == nil {
		t.Fatal("expected Agent B to be denied on scroll")
	}
	if _, err := admin.Grant(ctx, s2.Session.ID, server.GrantRequest{Target: "aws:scroll", TTL: "10m"}); err != nil {
		t.Fatal(err)
	}
	if _, err := agentB.FetchCredential(ctx, "aws", "scroll"); err != nil {
		t.Fatalf("Agent B should succeed after grant: %v", err)
	}

	// 6. Pause kill-switch blocks Agent B immediately.
	paused := true
	if _, err := admin.Pause(ctx, "agent-b", &paused); err != nil {
		t.Fatal(err)
	}
	if _, err := agentB.FetchCredential(ctx, "aws", "scroll"); err == nil {
		t.Fatal("expected paused Agent B to be denied")
	}
	paused = false
	if _, err := admin.Pause(ctx, "agent-b", &paused); err != nil {
		t.Fatal(err)
	}
	if _, err := agentB.FetchCredential(ctx, "aws", "scroll"); err != nil {
		t.Fatalf("resumed Agent B should succeed: %v", err)
	}

	// 7. JIT approval (`ask`) flow on prod profile.
	type fetchRes struct {
		data []byte
		err  error
	}
	ch := make(chan fetchRes, 1)
	go func() {
		data, err := agentAUnix.FetchCredential(ctx, "aws", "prod")
		ch <- fetchRes{data: data, err: err}
	}()

	var ask session.PendingAsk
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		asks, err := admin.ListAsks(ctx)
		if err == nil && len(asks) == 1 {
			ask = asks[0]
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ask.ID == "" {
		t.Fatal("pending ask did not show up on admin API")
	}
	if _, err := admin.ResolveAsk(ctx, ask.ID, server.ResolveAskRequest{
		Decision: session.AskAllow,
		TTL:      "15m",
	}); err != nil {
		t.Fatalf("ResolveAsk failed: %v", err)
	}

	res := <-ch
	if res.err != nil {
		t.Fatalf("Agent A prod fetch after approval failed: %v", res.err)
	}
	if !strings.Contains(string(res.data), "ASIA_prod-ro") {
		t.Fatalf("unexpected prod cred payload: %s", string(res.data))
	}

	// 8. Audit logs must never leak secrets.
	logs, err := admin.Logs(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) == 0 {
		t.Fatal("expected non-empty audit logs")
	}
	logJSON, _ := json.Marshal(logs)
	for _, secret := range []string{"secret_scroll-agent", "token_scroll-agent", s1.Token, s2.Token} {
		if strings.Contains(string(logJSON), secret) {
			t.Fatalf("audit logs leaked secret %q!", secret)
		}
	}
}

func TestGracefulShutdownWithActiveStreamAndReload(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "garmrel-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)

	adminSock := filepath.Join(sockDir, "admin.sock")
	agentSock := filepath.Join(sockDir, "agent.sock")

	cfg, err := config.Parse([]byte(fmt.Sprintf(`
agent_socket: %q
agent_http: ""
admin_socket: %q
aws:
  profiles:
    first:
      credential: "c1"
`, agentSock, adminSock)))
	if err != nil {
		t.Fatal(err)
	}

	reg := provider.NewRegistry(awsprov.New(cfg.AWS))
	mgr := session.NewManager(cfg, reg)
	srv := server.New(cfg, mgr, reg)

	srv.SetReloadFunc(func() (*config.Config, error) {
		newCfg, err := config.Parse([]byte(fmt.Sprintf(`
agent_socket: %q
agent_http: ""
admin_socket: %q
aws:
  profiles:
    first:
      credential: "c1"
    second:
      credential: "c2"
`, agentSock, adminSock)))
		if err != nil {
			return nil, err
		}
		reg.Set(awsprov.New(newCfg.AWS))
		mgr.UpdateConfig(newCfg)
		srv.UpdateConfig(newCfg)
		return newCfg, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx, 100*time.Millisecond); err != nil {
		cancel()
		t.Fatal(err)
	}

	admin := client.NewAdmin(adminSock)

	// Open a long-lived event stream (like `garm ui`).
	streamErrCh := make(chan error, 1)
	streamGotReload := make(chan bool, 1)
	go func() {
		err := admin.StreamEvents(context.Background(), func(ev session.AuditEvent) error {
			if ev.Event == "config_reloaded" {
				select {
				case streamGotReload <- true:
				default:
				}
			}
			return nil
		})
		streamErrCh <- err
	}()

	// Give stream a moment to connect.
	time.Sleep(50 * time.Millisecond)

	// Trigger live reload and verify second profile appears & event streams.
	if err := admin.Reload(context.Background()); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	select {
	case <-streamGotReload:
	case <-time.After(2 * time.Second):
		t.Fatal("event stream did not receive config_reloaded")
	}

	profs, err := admin.Profiles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(profs) != 2 {
		t.Fatalf("expected 2 profiles after reload, got %d", len(profs))
	}

	// Cancel server context and shut down: must complete quickly despite active stream!
	cancel()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer shutCancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown timed out or failed with active stream: %v", err)
	}
	select {
	case <-streamErrCh:
	case <-time.After(1 * time.Second):
		t.Fatal("stream did not close after server shutdown")
	}
}
