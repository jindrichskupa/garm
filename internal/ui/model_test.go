package ui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/provider"
	"github.com/jindrichskupa/garm/internal/server"
	"github.com/jindrichskupa/garm/internal/session"
)

type fakeBackend struct {
	status   *server.StatusResponse
	profiles []provider.ProfileMeta
	sessions []*session.Session
	asks     []session.PendingAsk
	logs     []session.AuditEvent

	grants       []server.GrantRequest
	revokes      [][2]string
	pauses       []string
	resolvedAsks []struct {
		id  string
		req server.ResolveAskRequest
	}
}

func (f *fakeBackend) Status(context.Context) (*server.StatusResponse, error) { return f.status, nil }
func (f *fakeBackend) Profiles(context.Context) ([]provider.ProfileMeta, error) {
	return f.profiles, nil
}
func (f *fakeBackend) ListSessions(context.Context) ([]*session.Session, error) {
	return f.sessions, nil
}
func (f *fakeBackend) ListAsks(context.Context) ([]session.PendingAsk, error) { return f.asks, nil }
func (f *fakeBackend) Logs(context.Context, int) ([]session.AuditEvent, error) {
	return f.logs, nil
}

func (f *fakeBackend) Grant(_ context.Context, ref string, req server.GrantRequest) (*server.GrantResponse, error) {
	f.grants = append(f.grants, req)
	g := &session.Grant{
		Provider: "aws",
		Profile:  strings.TrimPrefix(req.Target, "aws:"),
		Policy:   req.Policy,
	}
	if req.TTL != "" {
		if d, err := time.ParseDuration(req.TTL); err == nil {
			g.ExpiresAt = time.Now().Add(d)
		}
	}
	return &server.GrantResponse{
		Session: &session.Session{ID: ref, Label: "infra"},
		Grant:   g,
	}, nil
}

func (f *fakeBackend) Revoke(_ context.Context, ref, target string) (*session.Session, error) {
	f.revokes = append(f.revokes, [2]string{ref, target})
	return &session.Session{ID: ref, Label: "infra"}, nil
}

func (f *fakeBackend) Pause(_ context.Context, ref string, _ *bool) (*session.Session, error) {
	f.pauses = append(f.pauses, ref)
	return &session.Session{ID: ref, Label: "infra", Paused: true}, nil
}

func (f *fakeBackend) ResolveAsk(_ context.Context, askID string, req server.ResolveAskRequest) (*session.PendingAsk, error) {
	f.resolvedAsks = append(f.resolvedAsks, struct {
		id  string
		req server.ResolveAskRequest
	}{id: askID, req: req})
	return &session.PendingAsk{ID: askID}, nil
}

func sampleBackend(now time.Time) *fakeBackend {
	return &fakeBackend{
		status: &server.StatusResponse{
			StartedAt: now.Add(-10 * time.Minute),
			Providers: []provider.StatusItem{
				{Provider: "aws", Name: "scroll-agent", State: "valid", ExpiresAt: now.Add(time.Hour)},
				{Provider: "aws", Name: "org-sso", State: "needs_login", Message: "needs creds login"},
			},
		},
		profiles: []provider.ProfileMeta{
			{Provider: "aws", Name: "scroll", Region: "eu-west-1"},
			{Provider: "aws", Name: "prod", Region: "eu-west-1", Policy: config.PolicyAsk},
			{Provider: "aws", Name: "admin_blocked", Denied: true},
		},
		sessions: []*session.Session{
			{
				ID:        "ses_001",
				Label:     "infra:claude",
				PID:       4242,
				CreatedAt: now.Add(-2 * time.Minute),
				Grants: map[string]*session.Grant{
					"aws:scroll": {
						Provider:  "aws",
						Profile:   "scroll",
						Policy:    config.PolicyAllow,
						ExpiresAt: now.Add(45 * time.Minute),
					},
				},
			},
		},
		asks: []session.PendingAsk{
			{
				ID:        "ask_01",
				SessionID: "ses_001",
				Label:     "infra:claude",
				Provider:  "aws",
				Profile:   "prod",
				CreatedAt: now,
				ExpiresAt: now.Add(30 * time.Second),
			},
		},
		logs: []session.AuditEvent{
			{
				ID:        1,
				Timestamp: now,
				Event:     "cred_issued",
				SessionID: "ses_001",
				Label:     "infra:claude",
				Provider:  "aws",
				Profile:   "scroll",
				Decision:  "allow",
			},
		},
	}
}

func TestModelSnapshotViewAndExpiredCredsBanner(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	fb := sampleBackend(now)
	m := NewModel(fb)
	m.now = func() time.Time { return now }

	// Execute initial snapshot command.
	msg := m.fetchSnapshotCmd()()
	m.Update(msg)

	view := m.View()
	for _, want := range []string{
		"CONNECTED",
		"org-sso",
		"needs creds login",
		"Pending JIT Approvals (1)",
		"ask_01",
		"infra:claude",
		"[x]",
		"[?]",
		"[!]",
		"cred_issued",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("expected view to contain %q, got:\n%s", want, view)
		}
	}
}

func TestModelAskHotkeysAndKillSwitch(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	fb := sampleBackend(now)
	m := NewModel(fb)
	m.now = func() time.Time { return now }
	m.Update(m.fetchSnapshotCmd()())

	// Press '1' to approve pending ask for 15m.
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}})
	if cmd == nil {
		t.Fatal("expected command for '1' key on pending ask")
	}
	res := cmd()
	m.Update(res)

	if len(fb.resolvedAsks) != 1 || fb.resolvedAsks[0].req.Decision != session.AskAllow || fb.resolvedAsks[0].req.TTL != "15m" {
		t.Fatalf("unexpected resolved asks: %+v", fb.resolvedAsks)
	}

	// Press 'd' to deny.
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	cmd()
	if len(fb.resolvedAsks) != 2 || fb.resolvedAsks[1].req.Decision != session.AskDeny {
		t.Fatalf("expected deny ask resolution, got %+v", fb.resolvedAsks)
	}

	// Kill-switch 'p' pauses session, 'x' revokes session.
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	cmd()
	if len(fb.pauses) != 1 || fb.pauses[0] != "ses_001" {
		t.Fatalf("expected pause on ses_001, got %v", fb.pauses)
	}

	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	cmd()
	if len(fb.revokes) != 1 || fb.revokes[0] != [2]string{"ses_001", ""} {
		t.Fatalf("expected full session revoke on ses_001, got %v", fb.revokes)
	}
}

func TestModelProfileCheckboxToggleAndLiveEvents(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	fb := sampleBackend(now)
	fb.asks = nil // clear asks
	m := NewModel(fb)
	m.now = func() time.Time { return now }
	m.Update(m.fetchSnapshotCmd()())

	// Tab to Profiles pane.
	m.Update(tea.KeyMsg{Type: tea.KeyTab})
	if m.focus != focusProfiles {
		t.Fatalf("expected focusProfiles, got %v", m.focus)
	}

	// Profile 0 is aws:scroll (currently allowed) -> space revokes it.
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}})
	cmd()
	if len(fb.revokes) != 1 || fb.revokes[0] != [2]string{"ses_001", "aws:scroll"} {
		t.Fatalf("expected revoke of aws:scroll, got %v", fb.revokes)
	}

	// Move down to Profile 1 (aws:prod, currently ask) -> space grants allow.
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}})
	cmd()
	if len(fb.grants) != 1 || fb.grants[0].Target != "aws:prod" || fb.grants[0].Policy != config.PolicyAllow {
		t.Fatalf("expected allow grant for aws:prod, got %+v", fb.grants)
	}

	// Move down to Profile 2 (admin_blocked, denied by guard) -> space returns error, no API call.
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}})
	res := cmd().(actionResultMsg)
	if res.err == nil || !strings.Contains(res.err.Error(), "deny_credentials") {
		t.Fatalf("expected deny_credentials error, got %+v", res)
	}
	if len(fb.grants) != 1 {
		t.Fatalf("blocked profile must not call backend Grant")
	}

	// Live EventMsg appends once and deduplicates identical IDs.
	m.Update(EventMsg{Event: session.AuditEvent{ID: 2, Timestamp: now, Event: "session_paused", Label: "infra:claude"}})
	m.Update(EventMsg{Event: session.AuditEvent{ID: 2, Timestamp: now, Event: "session_paused", Label: "infra:claude"}})
	if len(m.logs) != 2 {
		t.Fatalf("expected 2 deduplicated audit log entries, got %d", len(m.logs))
	}
}
