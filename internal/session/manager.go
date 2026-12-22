package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/provider"
)

var (
	ErrUnauthorized     = errors.New("unauthorized")
	ErrSessionNotFound  = errors.New("session not found")
	ErrAmbiguousSession = errors.New("ambiguous session reference")
	ErrAskNotFound      = errors.New("pending ask not found")
	ErrAskTimedOut      = errors.New("approval request timed out")
	ErrAskDenied        = errors.New("approval request denied")
)

const (
	defaultAuditCapacity = 2000
	defaultReapInterval  = 5 * time.Second
)

// Grant represents a per-session authorization rule for a specific provider:profile.
type Grant struct {
	Provider  string        `json:"provider"`
	Profile   string        `json:"profile"`
	Policy    config.Policy `json:"policy"`
	GrantedAt time.Time     `json:"granted_at"`
	ExpiresAt time.Time     `json:"expires_at,omitempty"`
}

// Target returns the canonical "provider:profile" key.
func (g Grant) Target() string {
	return TargetKey(g.Provider, g.Profile)
}

// ExpiredAt reports whether the grant is expired at wall-clock time t.
// Monotonic clock readings are stripped so laptop sleep/suspend cannot stretch grant TTLs.
func (g Grant) ExpiredAt(t time.Time) bool {
	return !g.ExpiresAt.IsZero() && !t.Round(0).Before(g.ExpiresAt.Round(0))
}

// Session represents a single running agent session registered with garmd.
type Session struct {
	ID             string            `json:"id"`
	Label          string            `json:"label"`
	PID            int               `json:"pid,omitempty"`
	WorkDir        string            `json:"work_dir,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	LastUsedAt     time.Time         `json:"last_used_at,omitempty"`
	Paused         bool              `json:"paused"`
	DefaultProfile map[string]string `json:"default_profile,omitempty"`
	Grants         map[string]*Grant `json:"grants"`

	tokenHash [32]byte
}

// Clone returns a deep copy safe for JSON serialization outside the lock.
func (s *Session) Clone() *Session {
	cp := *s
	if s.DefaultProfile != nil {
		cp.DefaultProfile = make(map[string]string, len(s.DefaultProfile))
		for k, v := range s.DefaultProfile {
			cp.DefaultProfile[k] = v
		}
	}
	cp.Grants = make(map[string]*Grant, len(s.Grants))
	for k, g := range s.Grants {
		gcp := *g
		cp.Grants[k] = &gcp
	}
	return &cp
}

// CreateRequest holds parameters for registering a new agent session.
type CreateRequest struct {
	Label               string        `json:"label"`
	PID                 int           `json:"pid,omitempty"`
	WorkDir             string        `json:"work_dir,omitempty"`
	Allow               []string      `json:"allow,omitempty"`
	Ask                 []string      `json:"ask,omitempty"`
	Deny                []string      `json:"deny,omitempty"`
	TTL                 time.Duration `json:"ttl,omitempty"`
	DefaultProfile      string        `json:"default_profile,omitempty"`
	DefaultGCPProfile   string        `json:"default_gcp_profile,omitempty"`
	DefaultAzureProfile string        `json:"default_azure_profile,omitempty"`
}

// CreateResult contains the created session snapshot and its one-time plaintext token.
type CreateResult struct {
	Session *Session `json:"session"`
	Token   string   `json:"token"`
}

// AskDecision defines how an operator resolves a pending JIT approval request.
type AskDecision string

const (
	AskAllowOnce AskDecision = "allow_once"
	AskAllow     AskDecision = "allow"
	AskDeny      AskDecision = "deny"
)

// PendingAsk represents an in-flight credential request waiting for human approval.
type PendingAsk struct {
	ID        string    `json:"id"`
	SessionID string    `json:"session_id"`
	Label     string    `json:"label"`
	Provider  string    `json:"provider"`
	Profile   string    `json:"profile"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type pendingAskEntry struct {
	ask PendingAsk
	ch  chan askResolution
}

type askResolution struct {
	allowed bool
	reason  string
}

// AuditEvent is a structured audit log entry emitted on every session, policy, or credential event.
type AuditEvent struct {
	ID        uint64    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Event     string    `json:"event"`
	SessionID string    `json:"session_id,omitempty"`
	Label     string    `json:"label,omitempty"`
	Provider  string    `json:"provider,omitempty"`
	Profile   string    `json:"profile,omitempty"`
	Decision  string    `json:"decision,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	TTL       string    `json:"ttl,omitempty"`
	AskID     string    `json:"ask_id,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// Manager manages active agent sessions, grants, JIT approvals, audit events, and PID reaping.
type Manager struct {
	cfg      *config.Config
	registry *provider.Registry
	now      func() time.Time
	pidAlive func(int) bool

	saveMu      sync.Mutex
	auditMu     sync.Mutex
	mu          sync.RWMutex
	stateFile   string
	auditFile   string
	askNotifier func(PendingAsk)
	sessions    map[string]*Session
	byToken     map[[32]byte]string
	asks        map[string]*pendingAskEntry
	audit       []AuditEvent
	auditCap    int
	nextSeq     uint64
	subs        map[uint64]chan AuditEvent
	nextSubID   uint64
}

// NewManager creates a Manager backed by cfg and registry.
func NewManager(cfg *config.Config, registry *provider.Registry) *Manager {
	return &Manager{
		cfg:      cfg,
		registry: registry,
		now:      wallNow,
		pidAlive: processAlive,
		sessions: make(map[string]*Session),
		byToken:  make(map[[32]byte]string),
		asks:     make(map[string]*pendingAskEntry),
		audit:    make([]AuditEvent, 0, 128),
		auditCap: defaultAuditCapacity,
		subs:     make(map[uint64]chan AuditEvent),
	}
}

func wallNow() time.Time {
	return time.Now().UTC().Round(0)
}

// SetClock overrides the time source (intended for tests).
func (m *Manager) SetClock(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = fn
}

// SetPIDChecker overrides the PID liveness probe (intended for tests).
func (m *Manager) SetPIDChecker(fn func(int) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pidAlive = fn
}

// SetAskNotifier registers a callback invoked whenever a new JIT ask request is queued.
func (m *Manager) SetAskNotifier(fn func(PendingAsk)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.askNotifier = fn
}

// UpdateConfig hot-swaps the active configuration while preserving live sessions and tokens.
func (m *Manager) UpdateConfig(cfg *config.Config) {
	m.mu.Lock()
	m.cfg = cfg
	ev := m.appendAuditLocked(AuditEvent{
		Timestamp: m.now(),
		Event:     "config_reloaded",
		Reason:    fmt.Sprintf("%d aws profile(s)", len(cfg.AWS.Profiles)),
	})
	m.mu.Unlock()
	m.broadcast(ev)
}

// TargetKey normalizes a provider and profile into "provider:profile".
func TargetKey(prov, prof string) string {
	return prov + ":" + prof
}

// ParseTarget parses "provider:profile" or bare "profile" (defaulting provider to "aws").
func ParseTarget(target string) (prov, prof string, err error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", errors.New("empty profile target")
	}
	if idx := strings.IndexByte(target, ':'); idx >= 0 {
		prov = strings.TrimSpace(target[:idx])
		prof = strings.TrimSpace(target[idx+1:])
	} else {
		prov = "aws"
		prof = target
	}
	if prov == "" || prof == "" {
		return "", "", fmt.Errorf("invalid target %q (expected <provider>:<profile> or <profile>)", target)
	}
	return prov, prof, nil
}

// Create mints a new session with a random SHA-256-hashed token and applies path rules + explicit overrides.
func (m *Manager) Create(req CreateRequest) (*CreateResult, error) {
	id, err := randomID("ses", 6)
	if err != nil {
		return nil, err
	}
	token, hash, err := mintToken()
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	now := m.now()

	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = id
	}

	sess := &Session{
		ID:             id,
		Label:          label,
		PID:            req.PID,
		WorkDir:        req.WorkDir,
		CreatedAt:      now,
		DefaultProfile: make(map[string]string),
		Grants:         make(map[string]*Grant),
		tokenHash:      hash,
	}

	// 1. Apply matching config path rules (AWS + GCP + Azure).
	matched := m.cfg.MatchAllRules(req.WorkDir)
	m.applyProviderRuleLocked(sess, "aws", matched.AWS, req.TTL, now)
	m.applyProviderRuleLocked(sess, "gcp", matched.GCP, req.TTL, now)
	m.applyProviderRuleLocked(sess, "azure", matched.Azure, req.TTL, now)

	// 2. Apply explicit CLI/API overrides.
	for _, target := range req.Allow {
		p, pr, err := ParseTarget(target)
		if err != nil {
			m.mu.Unlock()
			return nil, err
		}
		m.applyGrantLocked(sess, p, pr, config.PolicyAllow, req.TTL, now)
	}
	for _, target := range req.Ask {
		p, pr, err := ParseTarget(target)
		if err != nil {
			m.mu.Unlock()
			return nil, err
		}
		m.applyGrantLocked(sess, p, pr, config.PolicyAsk, 0, now)
	}
	for _, target := range req.Deny {
		p, pr, err := ParseTarget(target)
		if err != nil {
			m.mu.Unlock()
			return nil, err
		}
		m.applyGrantLocked(sess, p, pr, config.PolicyDeny, 0, now)
	}
	if req.DefaultProfile != "" {
		p, pr, err := ParseTarget(req.DefaultProfile)
		if err != nil {
			m.mu.Unlock()
			return nil, err
		}
		sess.DefaultProfile[p] = pr
	}
	if req.DefaultGCPProfile != "" {
		sess.DefaultProfile["gcp"] = strings.TrimPrefix(strings.TrimSpace(req.DefaultGCPProfile), "gcp:")
	}
	if req.DefaultAzureProfile != "" {
		sess.DefaultProfile["azure"] = strings.TrimPrefix(strings.TrimSpace(req.DefaultAzureProfile), "azure:")
	}

	m.sessions[sess.ID] = sess
	m.byToken[hash] = sess.ID

	ev := m.appendAuditLocked(AuditEvent{
		Timestamp: now,
		Event:     "session_created",
		SessionID: sess.ID,
		Label:     sess.Label,
		Reason:    sess.WorkDir,
	})
	snapshot := sess.Clone()
	m.mu.Unlock()

	m.persistState()
	m.broadcast(ev)
	return &CreateResult{
		Session: snapshot,
		Token:   token,
	}, nil
}

// Authenticate validates a plaintext bearer token using its SHA-256 hash.
func (m *Manager) Authenticate(rawToken string) (*Session, error) {
	if rawToken == "" {
		return nil, ErrUnauthorized
	}
	hash := sha256.Sum256([]byte(rawToken))

	m.mu.RLock()
	id, ok := m.byToken[hash]
	if !ok {
		m.mu.RUnlock()
		return nil, ErrUnauthorized
	}
	sess, ok := m.sessions[id]
	if !ok {
		m.mu.RUnlock()
		return nil, ErrUnauthorized
	}
	cp := sess.Clone()
	m.mu.RUnlock()
	return cp, nil
}

// List returns all active sessions sorted by creation time.
func (m *Manager) List() []*Session {
	m.mu.RLock()
	out := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s.Clone())
	}
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// Get resolves a session by exact ID, unique ID prefix, or unique label.
func (m *Manager) Get(ref string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, err := m.resolveLocked(ref)
	if err != nil {
		return nil, err
	}
	return s.Clone(), nil
}

// Delete revokes and removes a session and cancels any pending asks for it.
func (m *Manager) Delete(ref, reason string) (*Session, error) {
	m.mu.Lock()
	sess, err := m.resolveLocked(ref)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	delete(m.sessions, sess.ID)
	delete(m.byToken, sess.tokenHash)

	// Deny any in-flight asks owned by this session.
	for askID, entry := range m.asks {
		if entry.ask.SessionID == sess.ID {
			delete(m.asks, askID)
			select {
			case entry.ch <- askResolution{allowed: false, reason: "session revoked"}:
			default:
			}
		}
	}

	ev := m.appendAuditLocked(AuditEvent{
		Timestamp: m.now(),
		Event:     "session_revoked",
		SessionID: sess.ID,
		Label:     sess.Label,
		Reason:    reason,
	})
	snapshot := sess.Clone()
	m.mu.Unlock()

	m.persistState()
	m.broadcast(ev)
	return snapshot, nil
}

// SetPaused sets or toggles the paused kill-switch state on a session.
func (m *Manager) SetPaused(ref string, paused *bool) (*Session, error) {
	m.mu.Lock()
	sess, err := m.resolveLocked(ref)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if paused == nil {
		sess.Paused = !sess.Paused
	} else {
		sess.Paused = *paused
	}
	evName := "session_resumed"
	if sess.Paused {
		evName = "session_paused"
	}
	ev := m.appendAuditLocked(AuditEvent{
		Timestamp: m.now(),
		Event:     evName,
		SessionID: sess.ID,
		Label:     sess.Label,
	})
	snapshot := sess.Clone()
	m.mu.Unlock()

	m.persistState()
	m.broadcast(ev)
	return snapshot, nil
}

// Grant adds or updates a profile grant on a session, capping TTL by the profile's max_ttl if set.
func (m *Manager) Grant(ref, prov, prof string, policy config.Policy, ttl time.Duration) (*Session, *Grant, error) {
	if policy == "" {
		policy = config.PolicyAllow
	}
	if !policy.Valid() {
		return nil, nil, fmt.Errorf("invalid policy %q", policy)
	}

	m.mu.Lock()
	sess, err := m.resolveLocked(ref)
	if err != nil {
		m.mu.Unlock()
		return nil, nil, err
	}
	now := m.now()
	g := m.applyGrantLocked(sess, prov, prof, policy, ttl, now)
	gcp := *g

	ttlStr := ""
	if !g.ExpiresAt.IsZero() {
		ttlStr = g.ExpiresAt.Sub(now).Round(time.Second).String()
	}
	ev := m.appendAuditLocked(AuditEvent{
		Timestamp: now,
		Event:     "grant_updated",
		SessionID: sess.ID,
		Label:     sess.Label,
		Provider:  prov,
		Profile:   prof,
		Decision:  string(policy),
		TTL:       ttlStr,
	})
	snapshot := sess.Clone()
	m.mu.Unlock()

	m.persistState()
	m.broadcast(ev)
	return snapshot, &gcp, nil
}

// RevokeGrant removes a specific provider:profile grant from a session.
func (m *Manager) RevokeGrant(ref, prov, prof string) (*Session, error) {
	m.mu.Lock()
	sess, err := m.resolveLocked(ref)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	key := TargetKey(prov, prof)
	delete(sess.Grants, key)

	ev := m.appendAuditLocked(AuditEvent{
		Timestamp: m.now(),
		Event:     "grant_revoked",
		SessionID: sess.ID,
		Label:     sess.Label,
		Provider:  prov,
		Profile:   prof,
		Decision:  string(config.PolicyDeny),
	})
	snapshot := sess.Clone()
	m.mu.Unlock()

	m.persistState()
	m.broadcast(ev)
	return snapshot, nil
}

// Authorize evaluates the effective policy for (sessionID, provider, profile) at the current time.
func (m *Manager) Authorize(sessionID, prov, prof string) (config.Policy, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sess, ok := m.sessions[sessionID]
	if !ok {
		return config.PolicyDeny, "session not found", ErrSessionNotFound
	}
	now := m.now()
	sess.LastUsedAt = now

	if sess.Paused {
		return config.PolicyDeny, "session paused", nil
	}

	key := TargetKey(prov, prof)
	if g, ok := sess.Grants[key]; ok {
		if g.ExpiredAt(now) {
			if meta, ok := m.profileMeta(prov, prof); ok && meta.Policy == config.PolicyAsk {
				return config.PolicyAsk, "grant expired", nil
			}
			return config.PolicyDeny, "grant expired", nil
		}
		return g.Policy, "session grant", nil
	}

	if meta, ok := m.profileMeta(prov, prof); ok && meta.Policy != "" {
		return meta.Policy, "profile policy", nil
	}

	return m.cfg.DefaultPolicy, "default policy", nil
}

// WaitForApproval enqueues a JIT approval request and blocks until resolved, timed out, or canceled.
func (m *Manager) WaitForApproval(ctx context.Context, sessionID, prov, prof string) (bool, string, error) {
	askID, err := randomID("ask", 4)
	if err != nil {
		return false, "", err
	}

	m.mu.Lock()
	sess, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return false, "session not found", ErrSessionNotFound
	}
	now := m.now()
	timeout := m.cfg.AskTimeout.Duration
	if timeout <= 0 {
		timeout = 45 * time.Second
	}

	entry := &pendingAskEntry{
		ask: PendingAsk{
			ID:        askID,
			SessionID: sess.ID,
			Label:     sess.Label,
			Provider:  prov,
			Profile:   prof,
			CreatedAt: now,
			ExpiresAt: now.Add(timeout),
		},
		ch: make(chan askResolution, 1),
	}
	m.asks[askID] = entry
	notifyFn := m.askNotifier
	ev := m.appendAuditLocked(AuditEvent{
		Timestamp: now,
		Event:     "ask_created",
		SessionID: sess.ID,
		Label:     sess.Label,
		Provider:  prov,
		Profile:   prof,
		AskID:     askID,
		Decision:  string(config.PolicyAsk),
	})
	m.mu.Unlock()

	if notifyFn != nil {
		notifyFn(entry.ask)
	}
	m.broadcast(ev)

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case res := <-entry.ch:
		return res.allowed, res.reason, nil
	case <-timer.C:
		m.removeAsk(askID, "ask_timeout", "timed out waiting for approval")
		return false, "approval timed out", ErrAskTimedOut
	case <-ctx.Done():
		m.removeAsk(askID, "ask_cancelled", "caller disconnected")
		return false, "caller disconnected", ctx.Err()
	}
}

func (m *Manager) removeAsk(askID, eventName, reason string) {
	m.mu.Lock()
	entry, ok := m.asks[askID]
	if ok {
		delete(m.asks, askID)
	}
	var ev AuditEvent
	if ok {
		ev = m.appendAuditLocked(AuditEvent{
			Timestamp: m.now(),
			Event:     eventName,
			SessionID: entry.ask.SessionID,
			Label:     entry.ask.Label,
			Provider:  entry.ask.Provider,
			Profile:   entry.ask.Profile,
			AskID:     askID,
			Decision:  string(config.PolicyDeny),
			Reason:    reason,
		})
	}
	m.mu.Unlock()
	if ok {
		m.broadcast(ev)
	}
}

// ListAsks returns all currently pending JIT approval requests sorted by creation time.
func (m *Manager) ListAsks() []PendingAsk {
	m.mu.RLock()
	out := make([]PendingAsk, 0, len(m.asks))
	for _, entry := range m.asks {
		out = append(out, entry.ask)
	}
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// ResolveAsk approves or denies a pending JIT ask request.
func (m *Manager) ResolveAsk(askID string, decision AskDecision, ttl time.Duration) (PendingAsk, error) {
	m.mu.Lock()
	entry, ok := m.asks[askID]
	if !ok {
		m.mu.Unlock()
		return PendingAsk{}, ErrAskNotFound
	}
	delete(m.asks, askID)

	now := m.now()
	var res askResolution
	var ttlStr string

	switch decision {
	case AskAllowOnce:
		res = askResolution{allowed: true, reason: "approved once"}
	case AskAllow:
		if sess, ok := m.sessions[entry.ask.SessionID]; ok {
			g := m.applyGrantLocked(sess, entry.ask.Provider, entry.ask.Profile, config.PolicyAllow, ttl, now)
			if !g.ExpiresAt.IsZero() {
				ttlStr = g.ExpiresAt.Sub(now).Round(time.Second).String()
			}
		}
		res = askResolution{allowed: true, reason: "approved"}
	case AskDeny:
		res = askResolution{allowed: false, reason: "denied by operator"}
	default:
		m.asks[askID] = entry // restore on invalid input
		m.mu.Unlock()
		return PendingAsk{}, fmt.Errorf("invalid ask decision %q", decision)
	}

	ev := m.appendAuditLocked(AuditEvent{
		Timestamp: now,
		Event:     "ask_resolved",
		SessionID: entry.ask.SessionID,
		Label:     entry.ask.Label,
		Provider:  entry.ask.Provider,
		Profile:   entry.ask.Profile,
		AskID:     askID,
		Decision:  string(decision),
		Reason:    res.reason,
		TTL:       ttlStr,
	})
	m.mu.Unlock()

	select {
	case entry.ch <- res:
	default:
	}
	if decision == AskAllow {
		m.persistState()
	}
	m.broadcast(ev)
	return entry.ask, nil
}

// RecordAudit appends an audit event and publishes it to subscribers.
func (m *Manager) RecordAudit(ev AuditEvent) AuditEvent {
	m.mu.Lock()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = m.now()
	}
	recorded := m.appendAuditLocked(ev)
	m.mu.Unlock()
	m.broadcast(recorded)
	return recorded
}

// RecentAudit returns up to the most recent limit audit events in chronological order.
func (m *Manager) RecentAudit(limit int) []AuditEvent {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if limit <= 0 || limit > len(m.audit) {
		limit = len(m.audit)
	}
	start := len(m.audit) - limit
	out := make([]AuditEvent, limit)
	copy(out, m.audit[start:])
	return out
}

// Subscribe returns a channel receiving live audit events and an unsubscribe cleanup function.
func (m *Manager) Subscribe() (<-chan AuditEvent, func()) {
	m.mu.Lock()
	m.nextSubID++
	id := m.nextSubID
	ch := make(chan AuditEvent, 64)
	m.subs[id] = ch
	m.mu.Unlock()

	unsub := func() {
		m.mu.Lock()
		if c, ok := m.subs[id]; ok {
			delete(m.subs, id)
			close(c)
		}
		m.mu.Unlock()
	}
	return ch, unsub
}

func (m *Manager) applyProviderRuleLocked(sess *Session, defaultProv string, rule config.ProviderRule, ttl time.Duration, now time.Time) {
	if rule.DefaultProfile != "" {
		sess.DefaultProfile[defaultProv] = strings.TrimPrefix(rule.DefaultProfile, defaultProv+":")
	}
	parseWithDefault := func(target string) (string, string, error) {
		target = strings.TrimSpace(target)
		if strings.Contains(target, ":") {
			return ParseTarget(target)
		}
		if target == "" {
			return "", "", errors.New("empty profile target")
		}
		return defaultProv, target, nil
	}
	for _, prof := range rule.Allow {
		p, pr, err := parseWithDefault(prof)
		if err != nil {
			continue
		}
		// Path rule allow respects profile-level "ask" policy; explicit CLI --allow overrides below.
		effectivePolicy := config.PolicyAllow
		if meta, ok := m.profileMeta(p, pr); ok && meta.Policy == config.PolicyAsk {
			effectivePolicy = config.PolicyAsk
		}
		m.applyGrantLocked(sess, p, pr, effectivePolicy, ttl, now)
	}
	for _, prof := range rule.Ask {
		p, pr, err := parseWithDefault(prof)
		if err != nil {
			continue
		}
		m.applyGrantLocked(sess, p, pr, config.PolicyAsk, 0, now)
	}
	for _, prof := range rule.Deny {
		p, pr, err := parseWithDefault(prof)
		if err != nil {
			continue
		}
		m.applyGrantLocked(sess, p, pr, config.PolicyDeny, 0, now)
	}
}

func (m *Manager) applyGrantLocked(sess *Session, prov, prof string, policy config.Policy, ttl time.Duration, now time.Time) *Grant {
	effectiveTTL := ttl
	if meta, ok := m.profileMeta(prov, prof); ok && meta.MaxTTL > 0 {
		if effectiveTTL == 0 || effectiveTTL > meta.MaxTTL {
			effectiveTTL = meta.MaxTTL
		}
	}

	g := &Grant{
		Provider:  prov,
		Profile:   prof,
		Policy:    policy,
		GrantedAt: now,
	}
	if policy == config.PolicyAllow && effectiveTTL > 0 {
		g.ExpiresAt = now.Add(effectiveTTL)
	}
	sess.Grants[TargetKey(prov, prof)] = g
	return g
}

func (m *Manager) profileMeta(prov, prof string) (provider.ProfileMeta, bool) {
	if m.registry == nil {
		return provider.ProfileMeta{}, false
	}
	p, ok := m.registry.Get(prov)
	if !ok {
		return provider.ProfileMeta{}, false
	}
	return p.Profile(prof)
}

func (m *Manager) resolveLocked(ref string) (*Session, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, ErrSessionNotFound
	}
	if s, ok := m.sessions[ref]; ok {
		return s, nil
	}

	var prefixMatches []*Session
	var labelMatches []*Session
	for _, s := range m.sessions {
		if strings.HasPrefix(s.ID, ref) {
			prefixMatches = append(prefixMatches, s)
		}
		if s.Label == ref {
			labelMatches = append(labelMatches, s)
		}
	}
	if len(prefixMatches) == 1 {
		return prefixMatches[0], nil
	}
	if len(prefixMatches) > 1 {
		return nil, fmt.Errorf("%w: %q matches %d session IDs", ErrAmbiguousSession, ref, len(prefixMatches))
	}
	if len(labelMatches) == 1 {
		return labelMatches[0], nil
	}
	if len(labelMatches) > 1 {
		return nil, fmt.Errorf("%w: %q matches %d session labels", ErrAmbiguousSession, ref, len(labelMatches))
	}
	return nil, fmt.Errorf("%w: %q", ErrSessionNotFound, ref)
}

func (m *Manager) appendAuditLocked(ev AuditEvent) AuditEvent {
	m.nextSeq++
	ev.ID = m.nextSeq
	if ev.Timestamp.IsZero() {
		ev.Timestamp = m.now()
	}
	if len(m.audit) >= m.auditCap {
		copy(m.audit, m.audit[1:])
		m.audit[len(m.audit)-1] = ev
	} else {
		m.audit = append(m.audit, ev)
	}
	return ev
}

func (m *Manager) broadcast(ev AuditEvent) {
	m.persistAudit(ev)
	m.mu.RLock()
	for _, ch := range m.subs {
		select {
		case ch <- ev:
		default:
			// Drop for slow consumers so the broker never blocks.
		}
	}
	m.mu.RUnlock()
}

func mintToken() (string, [32]byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", [32]byte{}, fmt.Errorf("generate session token: %w", err)
	}
	tok := "garm_" + base64.RawURLEncoding.EncodeToString(raw)
	return tok, sha256.Sum256([]byte(tok)), nil
}

func randomID(prefix string, numBytes int) (string, error) {
	raw := make([]byte, numBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return prefix + "_" + hex.EncodeToString(raw), nil
}
