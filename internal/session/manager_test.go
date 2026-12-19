package session

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/provider"
	awsprov "github.com/jindrichskupa/garm/internal/provider/aws"
)

func testManager(t *testing.T, clock *time.Time) *Manager {
	t.Helper()
	cfg, err := config.Parse([]byte(`
default_policy: "deny"
ask_timeout: "200ms"
aws:
  profiles:
    scroll:
      credential: "scroll-agent"
      max_ttl: "1h"
    prod:
      credential: "prod-ro"
      policy: "ask"
      max_ttl: "30m"
rules:
  - match: "/work/infra/*"
    aws:
      default_profile: "scroll"
      allow: ["scroll", "prod"]
`))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	reg := provider.NewRegistry(awsprov.New(cfg.AWS))
	mgr := NewManager(cfg, reg)
	mgr.SetClock(func() time.Time { return *clock })
	return mgr
}

func TestTokenIsolationAndTTLExpiry(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	mgr := testManager(t, &now)

	s1, err := mgr.Create(CreateRequest{Label: "agent-1", Allow: []string{"scroll"}, TTL: 5 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := mgr.Create(CreateRequest{Label: "agent-2"})
	if err != nil {
		t.Fatal(err)
	}

	// Tokens authenticate only their own session.
	got1, err := mgr.Authenticate(s1.Token)
	if err != nil || got1.ID != s1.Session.ID {
		t.Fatalf("expected s1, got %v (%v)", got1, err)
	}
	got2, err := mgr.Authenticate(s2.Token)
	if err != nil || got2.ID != s2.Session.ID {
		t.Fatalf("expected s2, got %v (%v)", got2, err)
	}
	if _, err := mgr.Authenticate("garm_invalid"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}

	// s1 can access scroll; s2 is denied by default.
	pol1, _, err := mgr.Authorize(s1.Session.ID, "aws", "scroll")
	if err != nil || pol1 != config.PolicyAllow {
		t.Fatalf("expected s1 allow, got %s (%v)", pol1, err)
	}
	pol2, _, err := mgr.Authorize(s2.Session.ID, "aws", "scroll")
	if err != nil || pol2 != config.PolicyDeny {
		t.Fatalf("expected s2 deny, got %s (%v)", pol2, err)
	}

	// TTL of 5h was capped by profile max_ttl (1h).
	now = now.Add(61 * time.Minute)
	pol1Expired, reason, err := mgr.Authorize(s1.Session.ID, "aws", "scroll")
	if err != nil || pol1Expired != config.PolicyDeny || reason != "grant expired" {
		t.Fatalf("expected expired grant deny, got %s (%s, %v)", pol1Expired, reason, err)
	}
}

func TestPathRuleRespectsProfileAskPolicy(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	mgr := testManager(t, &now)

	res, err := mgr.Create(CreateRequest{Label: "infra", WorkDir: "/work/infra/app"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Session.DefaultProfile["aws"] != "scroll" {
		t.Fatalf("expected default profile scroll, got %q", res.Session.DefaultProfile["aws"])
	}
	polScroll, _, _ := mgr.Authorize(res.Session.ID, "aws", "scroll")
	if polScroll != config.PolicyAllow {
		t.Fatalf("expected scroll allow, got %s", polScroll)
	}
	// prod has profile-level policy: ask, so path rule allow should still stay ask!
	polProd, _, _ := mgr.Authorize(res.Session.ID, "aws", "prod")
	if polProd != config.PolicyAsk {
		t.Fatalf("expected prod ask, got %s", polProd)
	}
}

func TestPauseKillSwitchAndPIDReaper(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	mgr := testManager(t, &now)

	alive := map[int]bool{1001: true, 1002: false}
	mgr.SetPIDChecker(func(pid int) bool { return alive[pid] })

	s1, _ := mgr.Create(CreateRequest{Label: "live", PID: 1001, Allow: []string{"scroll"}})
	s2, _ := mgr.Create(CreateRequest{Label: "dead", PID: 1002, Allow: []string{"scroll"}})

	// Pause s1.
	paused := true
	if _, err := mgr.SetPaused(s1.Session.ID, &paused); err != nil {
		t.Fatal(err)
	}
	pol, reason, _ := mgr.Authorize(s1.Session.ID, "aws", "scroll")
	if pol != config.PolicyDeny || reason != "session paused" {
		t.Fatalf("expected paused deny, got %s (%s)", pol, reason)
	}

	// Reap dead PIDs.
	reaped := mgr.ReapDeadPIDs()
	if reaped != 1 {
		t.Fatalf("expected 1 reaped session, got %d", reaped)
	}
	if _, err := mgr.Authenticate(s2.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("dead session token should be revoked, got %v", err)
	}
	if _, err := mgr.Authenticate(s1.Token); err != nil {
		t.Fatalf("live session token should still work, got %v", err)
	}
}

func TestAskQueueApproveAndTimeout(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	mgr := testManager(t, &now)

	s, _ := mgr.Create(CreateRequest{Label: "ask-agent"})

	// 1. Timeout case.
	allowed, _, err := mgr.WaitForApproval(context.Background(), s.Session.ID, "aws", "prod")
	if allowed || !errors.Is(err, ErrAskTimedOut) {
		t.Fatalf("expected timeout, got allowed=%v err=%v", allowed, err)
	}

	// 2. Approve with TTL case.
	done := make(chan bool, 1)
	go func() {
		ok, _, _ := mgr.WaitForApproval(context.Background(), s.Session.ID, "aws", "prod")
		done <- ok
	}()

	var ask PendingAsk
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		asks := mgr.ListAsks()
		if len(asks) == 1 {
			ask = asks[0]
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if ask.ID == "" {
		t.Fatal("pending ask did not appear")
	}

	if _, err := mgr.ResolveAsk(ask.ID, AskAllow, 15*time.Minute); err != nil {
		t.Fatalf("ResolveAsk failed: %v", err)
	}
	if !<-done {
		t.Fatal("expected WaitForApproval to return allowed=true")
	}

	// Grant should now allow subsequent requests without asking again.
	pol, _, _ := mgr.Authorize(s.Session.ID, "aws", "prod")
	if pol != config.PolicyAllow {
		t.Fatalf("expected prod to now be allowed, got %s", pol)
	}

	// Once the 15m approval expires, an `ask` profile must fall back to PolicyAsk (not hard deny).
	now = now.Add(16 * time.Minute)
	polAfter, reason, _ := mgr.Authorize(s.Session.ID, "aws", "prod")
	if polAfter != config.PolicyAsk || reason != "grant expired" {
		t.Fatalf("expected expired ask-profile grant to re-prompt (PolicyAsk), got %s (%s)", polAfter, reason)
	}
}

func TestGrantExpiredAtUsesWallClock(t *testing.T) {
	// wallNow strips monotonic readings so laptop sleep cannot stretch TTLs.
	n := wallNow()
	if n.String() != n.Round(0).String() {
		t.Fatalf("wallNow must strip monotonic clock reading, got %s", n.String())
	}

	// Simulate an ExpiresAt created from time.Now() (which carries monotonic clock)
	// compared against a wall-clock time after expiry.
	base := time.Now()
	g := Grant{ExpiresAt: base.Add(-1 * time.Second)}
	if !g.ExpiredAt(base) {
		t.Fatal("expected grant to be expired")
	}
	if !g.ExpiredAt(base.Round(0)) {
		t.Fatal("expected grant to be expired against stripped wall clock")
	}
}

func TestStatePersistenceAcrossRestart(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	statePath := filepath.Join(t.TempDir(), "state.json")

	// 1. First manager creates two sessions (one alive PID, one dead PID) and persists state.
	mgr1 := testManager(t, &now)
	alive := map[int]bool{2001: true, 2002: false}
	mgr1.SetPIDChecker(func(pid int) bool { return alive[pid] })
	if n, err := mgr1.SetStateFile(statePath); err != nil || n != 0 {
		t.Fatalf("initial SetStateFile: n=%d err=%v", n, err)
	}

	sAlive, err := mgr1.Create(CreateRequest{Label: "surviving", PID: 2001, Allow: []string{"scroll"}, TTL: 30 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	sDead, err := mgr1.Create(CreateRequest{Label: "exited", PID: 2002, Allow: []string{"scroll"}})
	if err != nil {
		t.Fatal(err)
	}

	// Verify file permissions (0600) and zero plaintext token leakage.
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 state file, got %o", info.Mode().Perm())
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), sAlive.Token) || strings.Contains(string(raw), sDead.Token) {
		t.Fatalf("state file must never contain plaintext tokens!")
	}

	// 2. Second manager starts fresh from statePath (simulating `garm serve` restart / upgrade).
	mgr2 := testManager(t, &now)
	mgr2.SetPIDChecker(func(pid int) bool { return alive[pid] })
	restored, err := mgr2.SetStateFile(statePath)
	if err != nil {
		t.Fatalf("restore SetStateFile failed: %v", err)
	}
	if restored != 1 {
		t.Fatalf("expected 1 alive session restored (dead PID reaped), got %d", restored)
	}

	// Surviving session still authenticates with its original token and keeps its grant.
	got, err := mgr2.Authenticate(sAlive.Token)
	if err != nil || got.ID != sAlive.Session.ID {
		t.Fatalf("surviving token failed after restart: %v (%v)", got, err)
	}
	pol, _, err := mgr2.Authorize(got.ID, "aws", "scroll")
	if err != nil || pol != config.PolicyAllow {
		t.Fatalf("surviving grant failed after restart: %s (%v)", pol, err)
	}

	// Dead PID session was reaped on restore.
	if _, err := mgr2.Authenticate(sDead.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected dead PID token to be unauthorized after restore, got %v", err)
	}
}

func TestAuditLogPersistenceAcrossRestart(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	mgr1 := testManager(t, &now)
	if n, err := mgr1.SetAuditFile(auditPath); err != nil || n != 0 {
		t.Fatalf("initial SetAuditFile: n=%d err=%v", n, err)
	}

	s, err := mgr1.Create(CreateRequest{Label: "audit-agent", Allow: []string{"scroll"}})
	if err != nil {
		t.Fatal(err)
	}
	mgr1.RecordAudit(AuditEvent{
		Event:     "cred_issued",
		SessionID: s.Session.ID,
		Label:     s.Session.Label,
		Provider:  "aws",
		Profile:   "scroll",
		Decision:  "allow",
	})

	info, err := os.Stat(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 audit file, got %o", info.Mode().Perm())
	}

	// Simulate daemon restart: new manager restores audit history and continues sequence IDs.
	mgr2 := testManager(t, &now)
	restored, err := mgr2.SetAuditFile(auditPath)
	if err != nil {
		t.Fatalf("restore SetAuditFile failed: %v", err)
	}
	if restored != 2 {
		t.Fatalf("expected 2 restored audit events, got %d", restored)
	}

	nextEv := mgr2.RecordAudit(AuditEvent{Event: "session_paused", Label: "audit-agent"})
	if nextEv.ID != 3 {
		t.Fatalf("expected monotonic audit ID 3 after restart, got %d", nextEv.ID)
	}
	recent := mgr2.RecentAudit(10)
	if len(recent) != 3 || recent[0].Event != "session_created" || recent[1].Event != "cred_issued" || recent[2].Event != "session_paused" {
		t.Fatalf("unexpected restored audit log: %+v", recent)
	}
}
