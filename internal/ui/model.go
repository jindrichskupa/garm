package ui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/provider"
	"github.com/jindrichskupa/garm/internal/server"
	"github.com/jindrichskupa/garm/internal/session"
)

// Backend abstracts the garmd Admin API so the TUI can be tested without Unix sockets.
type Backend interface {
	Status(ctx context.Context) (*server.StatusResponse, error)
	Profiles(ctx context.Context) ([]provider.ProfileMeta, error)
	ListSessions(ctx context.Context) ([]*session.Session, error)
	ListAsks(ctx context.Context) ([]session.PendingAsk, error)
	Logs(ctx context.Context, limit int) ([]session.AuditEvent, error)
	Grant(ctx context.Context, ref string, req server.GrantRequest) (*server.GrantResponse, error)
	Revoke(ctx context.Context, ref, target string) (*session.Session, error)
	Pause(ctx context.Context, ref string, paused *bool) (*session.Session, error)
	ResolveAsk(ctx context.Context, askID string, req server.ResolveAskRequest) (*session.PendingAsk, error)
}

type focusPane int

const (
	focusSessions focusPane = iota
	focusProfiles
	focusAsks
)

const (
	maxAuditEntries       = 200
	statusRefreshEverySec = 15
	apiCallTimeout        = 5 * time.Second
)

// Messages processed by the Bubble Tea event loop.
type (
	tickMsg time.Time

	snapshotMsg struct {
		status   *server.StatusResponse
		profiles []provider.ProfileMeta
		sessions []*session.Session
		asks     []session.PendingAsk
		logs     []session.AuditEvent
		err      error
	}

	stateRefreshMsg struct {
		sessions []*session.Session
		asks     []session.PendingAsk
		err      error
	}

	statusRefreshMsg struct {
		status *server.StatusResponse
		err    error
	}

	actionResultMsg struct {
		message string
		err     error
	}

	// EventMsg delivers a live NDJSON audit event streamed from /admin/v1/events.
	EventMsg struct {
		Event session.AuditEvent
	}

	// StreamStateMsg reports connectivity state of the background /admin/v1/events stream.
	StreamStateMsg struct {
		Connected bool
		Err       error
	}
)

// Model implements tea.Model for `garm ui`.
type Model struct {
	backend Backend
	styles  styles
	now     func() time.Time

	width  int
	height int

	connected bool
	lastErr   string
	flash     string
	flashErr  bool

	status   *server.StatusResponse
	profiles []provider.ProfileMeta
	sessions []*session.Session
	asks     []session.PendingAsk
	logs     []session.AuditEvent

	focus          focusPane
	selectedSess   int
	selectedProf   int
	selectedAsk    int
	tickCount      int
	seenEventIDMax uint64
}

// NewModel constructs a Bubble Tea Model backed by backend.
func NewModel(backend Backend) *Model {
	return &Model{
		backend: backend,
		styles:  defaultStyles(),
		now:     func() time.Time { return time.Now().UTC().Round(0) },
		width:   100,
		height:  32,
		focus:   focusSessions,
	}
}

// Init kicks off the initial full snapshot fetch and 1-second UI tick.
func (m *Model) Init() tea.Cmd {
	return tea.Batch(
		m.fetchSnapshotCmd(),
		tickEverySecond(),
	)
}

// Update handles keyboard input, live events, periodic ticks, and async API results.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tickMsg:
		m.tickCount++
		cmds := []tea.Cmd{tickEverySecond()}
		if m.tickCount%statusRefreshEverySec == 0 {
			cmds = append(cmds, m.fetchStatusCmd())
		}
		if !m.connected && m.tickCount%3 == 0 {
			cmds = append(cmds, m.fetchSnapshotCmd())
		}
		return m, tea.Batch(cmds...)

	case snapshotMsg:
		if msg.err != nil {
			m.connected = false
			m.lastErr = msg.err.Error()
			return m, nil
		}
		m.connected = true
		m.lastErr = ""
		m.status = msg.status
		m.profiles = msg.profiles
		m.sessions = msg.sessions
		m.asks = msg.asks
		m.logs = trimLogs(msg.logs)
		for _, ev := range m.logs {
			if ev.ID > m.seenEventIDMax {
				m.seenEventIDMax = ev.ID
			}
		}
		m.clampCursors()
		return m, nil

	case stateRefreshMsg:
		if msg.err != nil {
			m.connected = false
			m.lastErr = msg.err.Error()
			return m, nil
		}
		m.connected = true
		m.lastErr = ""
		m.sessions = msg.sessions
		m.asks = msg.asks
		m.clampCursors()
		return m, nil

	case statusRefreshMsg:
		if msg.err != nil {
			m.connected = false
			m.lastErr = msg.err.Error()
			return m, nil
		}
		m.connected = true
		m.lastErr = ""
		m.status = msg.status
		return m, nil

	case EventMsg:
		m.connected = true
		m.lastErr = ""
		if msg.Event.ID == 0 || msg.Event.ID > m.seenEventIDMax {
			if msg.Event.ID > m.seenEventIDMax {
				m.seenEventIDMax = msg.Event.ID
			}
			m.logs = trimLogs(append(m.logs, msg.Event))
		}
		if msg.Event.Event == "config_reloaded" {
			m.flash = "Config reloaded"
			m.flashErr = false
			return m, m.fetchSnapshotCmd()
		}
		return m, m.fetchStateCmd()

	case StreamStateMsg:
		m.connected = msg.Connected
		if msg.Err != nil {
			m.lastErr = msg.Err.Error()
		} else if msg.Connected {
			m.lastErr = ""
			return m, m.fetchSnapshotCmd()
		}
		return m, nil

	case actionResultMsg:
		if msg.err != nil {
			m.flash = msg.err.Error()
			m.flashErr = true
			return m, nil
		}
		m.flash = msg.message
		m.flashErr = false
		return m, m.fetchStateCmd()

	case tea.KeyMsg:
		return m.handleKey(msg)
	}

	return m, nil
}

func (m *Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()

	switch key {
	case "q", "ctrl+c":
		return m, tea.Quit

	case "r":
		m.flash = "Refreshing..."
		m.flashErr = false
		return m, m.fetchSnapshotCmd()

	case "tab":
		m.cycleFocus(1)
		return m, nil

	case "shift+tab":
		m.cycleFocus(-1)
		return m, nil

	case "up", "k":
		m.moveCursor(-1)
		return m, nil

	case "down", "j":
		m.moveCursor(1)
		return m, nil

	case "left", "h":
		if m.focus == focusProfiles {
			m.focus = focusSessions
		}
		return m, nil

	case "right", "l":
		if m.focus == focusSessions && len(m.profiles) > 0 {
			m.focus = focusProfiles
		}
		return m, nil

	// Global JIT approval shortcuts whenever at least one ask is pending.
	case "a":
		if ask, ok := m.currentAsk(); ok {
			return m, m.resolveAskCmd(ask, session.AskAllow, "")
		}
		return m, nil

	case "1":
		if ask, ok := m.currentAsk(); ok {
			return m, m.resolveAskCmd(ask, session.AskAllow, "15m")
		}
		if m.focus == focusProfiles {
			return m, m.grantSelectedProfileCmd(config.PolicyAllow, "15m")
		}
		return m, nil

	case "o":
		if ask, ok := m.currentAsk(); ok {
			return m, m.resolveAskCmd(ask, session.AskAllowOnce, "")
		}
		return m, nil

	case "d":
		if ask, ok := m.currentAsk(); ok {
			return m, m.resolveAskCmd(ask, session.AskDeny, "")
		}
		return m, nil

	// Kill-switch shortcuts for the currently selected session.
	case "p":
		if sess, ok := m.currentSession(); ok {
			return m, m.togglePauseCmd(sess)
		}
		return m, nil

	case "x":
		if sess, ok := m.currentSession(); ok {
			return m, m.revokeSessionCmd(sess)
		}
		return m, nil

	// Profile checkbox toggles.
	case " ", "enter":
		if m.focus == focusSessions && key == "enter" {
			if len(m.profiles) > 0 {
				m.focus = focusProfiles
			}
			return m, nil
		}
		if m.focus == focusProfiles {
			return m, m.toggleSelectedProfileCmd()
		}
		if m.focus == focusAsks {
			if ask, ok := m.currentAsk(); ok {
				return m, m.resolveAskCmd(ask, session.AskAllow, "")
			}
		}
		return m, nil

	case "m":
		if m.focus == focusProfiles {
			return m, m.cycleSelectedProfilePolicyCmd()
		}
		return m, nil
	}

	return m, nil
}

func (m *Model) cycleFocus(dir int) {
	panes := []focusPane{focusSessions, focusProfiles}
	if len(m.asks) > 0 {
		panes = append(panes, focusAsks)
	}
	idx := 0
	for i, p := range panes {
		if p == m.focus {
			idx = i
			break
		}
	}
	idx = (idx + dir + len(panes)) % len(panes)
	m.focus = panes[idx]
}

func (m *Model) moveCursor(delta int) {
	switch m.focus {
	case focusSessions:
		m.selectedSess = clamp(m.selectedSess+delta, 0, len(m.sessions)-1)
	case focusProfiles:
		m.selectedProf = clamp(m.selectedProf+delta, 0, len(m.profiles)-1)
	case focusAsks:
		m.selectedAsk = clamp(m.selectedAsk+delta, 0, len(m.asks)-1)
	}
}

func (m *Model) clampCursors() {
	m.selectedSess = clamp(m.selectedSess, 0, len(m.sessions)-1)
	m.selectedProf = clamp(m.selectedProf, 0, len(m.profiles)-1)
	m.selectedAsk = clamp(m.selectedAsk, 0, len(m.asks)-1)
	if m.focus == focusAsks && len(m.asks) == 0 {
		m.focus = focusSessions
	}
}

func (m *Model) currentSession() (*session.Session, bool) {
	if len(m.sessions) == 0 || m.selectedSess < 0 || m.selectedSess >= len(m.sessions) {
		return nil, false
	}
	return m.sessions[m.selectedSess], true
}

func (m *Model) currentProfile() (provider.ProfileMeta, bool) {
	if len(m.profiles) == 0 || m.selectedProf < 0 || m.selectedProf >= len(m.profiles) {
		return provider.ProfileMeta{}, false
	}
	return m.profiles[m.selectedProf], true
}

func (m *Model) currentAsk() (session.PendingAsk, bool) {
	if len(m.asks) == 0 || m.selectedAsk < 0 || m.selectedAsk >= len(m.asks) {
		return session.PendingAsk{}, false
	}
	return m.asks[m.selectedAsk], true
}

// effectiveProfilePolicy computes the visual checkbox state for a (session, profile) pair.
func (m *Model) effectiveProfilePolicy(sess *session.Session, prof provider.ProfileMeta) (config.Policy, *session.Grant) {
	if sess == nil {
		return config.PolicyDeny, nil
	}
	now := m.now()
	key := session.TargetKey(prof.Provider, prof.Name)
	if g, ok := sess.Grants[key]; ok {
		if g.ExpiredAt(now) {
			if prof.Policy == config.PolicyAsk {
				return config.PolicyAsk, g
			}
			return config.PolicyDeny, g
		}
		return g.Policy, g
	}
	if prof.Policy != "" {
		return prof.Policy, nil
	}
	return config.PolicyDeny, nil
}

func (m *Model) toggleSelectedProfileCmd() tea.Cmd {
	sess, ok := m.currentSession()
	if !ok {
		return nil
	}
	prof, ok := m.currentProfile()
	if !ok {
		return nil
	}
	if prof.Denied {
		return func() tea.Msg {
			return actionResultMsg{err: fmt.Errorf("%s:%s is blocked by deny_credentials", prof.Provider, prof.Name)}
		}
	}

	pol, _ := m.effectiveProfilePolicy(sess, prof)
	target := session.TargetKey(prof.Provider, prof.Name)
	if pol == config.PolicyAllow {
		return func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
			defer cancel()
			if _, err := m.backend.Revoke(ctx, sess.ID, target); err != nil {
				return actionResultMsg{err: err}
			}
			return actionResultMsg{message: fmt.Sprintf("Revoked %s from %s", target, sess.Label)}
		}
	}
	return m.grantSelectedProfileCmd(config.PolicyAllow, "")
}

func (m *Model) cycleSelectedProfilePolicyCmd() tea.Cmd {
	sess, ok := m.currentSession()
	if !ok {
		return nil
	}
	prof, ok := m.currentProfile()
	if !ok {
		return nil
	}
	if prof.Denied {
		return func() tea.Msg {
			return actionResultMsg{err: fmt.Errorf("%s:%s is blocked by deny_credentials", prof.Provider, prof.Name)}
		}
	}
	pol, _ := m.effectiveProfilePolicy(sess, prof)
	next := config.PolicyAllow
	switch pol {
	case config.PolicyAllow:
		next = config.PolicyAsk
	case config.PolicyAsk:
		next = config.PolicyDeny
	default:
		next = config.PolicyAllow
	}
	return m.grantSelectedProfileCmd(next, "")
}

func (m *Model) grantSelectedProfileCmd(policy config.Policy, ttl string) tea.Cmd {
	sess, ok := m.currentSession()
	if !ok {
		return nil
	}
	prof, ok := m.currentProfile()
	if !ok {
		return nil
	}
	if prof.Denied {
		return func() tea.Msg {
			return actionResultMsg{err: fmt.Errorf("%s:%s is blocked by deny_credentials", prof.Provider, prof.Name)}
		}
	}
	target := session.TargetKey(prof.Provider, prof.Name)
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
		defer cancel()
		resp, err := m.backend.Grant(ctx, sess.ID, server.GrantRequest{
			Target: target,
			Policy: policy,
			TTL:    ttl,
		})
		if err != nil {
			return actionResultMsg{err: err}
		}
		extra := ""
		if !resp.Grant.ExpiresAt.IsZero() {
			extra = fmt.Sprintf(" (%s)", time.Until(resp.Grant.ExpiresAt).Round(time.Second))
		}
		return actionResultMsg{
			message: fmt.Sprintf("Set %s=%s on %s%s", target, resp.Grant.Policy, sess.Label, extra),
		}
	}
}

func (m *Model) togglePauseCmd(sess *session.Session) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
		defer cancel()
		updated, err := m.backend.Pause(ctx, sess.ID, nil)
		if err != nil {
			return actionResultMsg{err: err}
		}
		if updated.Paused {
			return actionResultMsg{message: fmt.Sprintf("Paused session %s (%s)", updated.Label, updated.ID)}
		}
		return actionResultMsg{message: fmt.Sprintf("Resumed session %s (%s)", updated.Label, updated.ID)}
	}
}

func (m *Model) revokeSessionCmd(sess *session.Session) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
		defer cancel()
		if _, err := m.backend.Revoke(ctx, sess.ID, ""); err != nil {
			return actionResultMsg{err: err}
		}
		return actionResultMsg{message: fmt.Sprintf("Revoked session %s (%s)", sess.Label, sess.ID)}
	}
}

func (m *Model) resolveAskCmd(ask session.PendingAsk, decision session.AskDecision, ttl string) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
		defer cancel()
		if _, err := m.backend.ResolveAsk(ctx, ask.ID, server.ResolveAskRequest{
			Decision: decision,
			TTL:      ttl,
		}); err != nil {
			return actionResultMsg{err: err}
		}
		desc := string(decision)
		if ttl != "" {
			desc += " " + ttl
		}
		return actionResultMsg{
			message: fmt.Sprintf("Ask %s (%s -> %s:%s): %s", ask.ID, ask.Label, ask.Provider, ask.Profile, desc),
		}
	}
}

func (m *Model) fetchSnapshotCmd() tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
		defer cancel()

		st, err := m.backend.Status(ctx)
		if err != nil {
			return snapshotMsg{err: err}
		}
		profs, err := m.backend.Profiles(ctx)
		if err != nil {
			return snapshotMsg{err: err}
		}
		sessions, err := m.backend.ListSessions(ctx)
		if err != nil {
			return snapshotMsg{err: err}
		}
		asks, err := m.backend.ListAsks(ctx)
		if err != nil {
			return snapshotMsg{err: err}
		}
		logs, err := m.backend.Logs(ctx, 100)
		if err != nil {
			return snapshotMsg{err: err}
		}
		return snapshotMsg{
			status:   st,
			profiles: profs,
			sessions: sessions,
			asks:     asks,
			logs:     logs,
		}
	}
}

func (m *Model) fetchStateCmd() tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
		defer cancel()

		sessions, err := m.backend.ListSessions(ctx)
		if err != nil {
			return stateRefreshMsg{err: err}
		}
		asks, err := m.backend.ListAsks(ctx)
		if err != nil {
			return stateRefreshMsg{err: err}
		}
		return stateRefreshMsg{sessions: sessions, asks: asks}
	}
}

func (m *Model) fetchStatusCmd() tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
		defer cancel()
		st, err := m.backend.Status(ctx)
		if err != nil {
			return statusRefreshMsg{err: err}
		}
		return statusRefreshMsg{status: st}
	}
}

func tickEverySecond() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func trimLogs(in []session.AuditEvent) []session.AuditEvent {
	if len(in) <= maxAuditEntries {
		return in
	}
	out := make([]session.AuditEvent, maxAuditEntries)
	copy(out, in[len(in)-maxAuditEntries:])
	return out
}

func clamp(v, lo, hi int) int {
	if hi < lo {
		return lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func expiredProviderItems(st *server.StatusResponse, now time.Time) []provider.StatusItem {
	if st == nil {
		return nil
	}
	var bad []provider.StatusItem
	for _, item := range st.Providers {
		state := strings.ToLower(item.State)
		if state == "needs_login" || state == "expired" || state == "unreachable" || state == "error" ||
			(!item.ExpiresAt.IsZero() && !item.ExpiresAt.After(now)) {
			bad = append(bad, item)
		}
	}
	return bad
}
