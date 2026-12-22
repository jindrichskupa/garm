package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/provider"
	"github.com/jindrichskupa/garm/internal/session"
)

// Server runs both the Agent Plane (Unix socket + optional loopback HTTP) and Admin Plane (Unix socket).
type Server struct {
	cfg       *config.Config
	mgr       *session.Manager
	registry  *provider.Registry
	startedAt time.Time

	mu             sync.RWMutex
	reloadFn       func() (*config.Config, error)
	credErrHook    func(sess *session.Session, prov, prof string, err error)
	cancelBase     context.CancelFunc
	shutdownCh     chan struct{}
	boundAgentHTTP string
	listeners      []net.Listener
	httpServers    []*http.Server
	socketPaths    []string
}

// New creates a new garmd Server.
func New(cfg *config.Config, mgr *session.Manager, registry *provider.Registry) *Server {
	return &Server{
		cfg:        cfg,
		mgr:        mgr,
		registry:   registry,
		startedAt:  time.Now().UTC().Round(0),
		shutdownCh: make(chan struct{}),
	}
}

// SetReloadFunc registers the callback invoked by POST /admin/v1/reload.
func (s *Server) SetReloadFunc(fn func() (*config.Config, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadFn = fn
}

// SetCredErrorHook registers a callback invoked when an upstream credential fetch fails.
func (s *Server) SetCredErrorHook(fn func(sess *session.Session, prov, prof string, err error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.credErrHook = fn
}

// UpdateConfig hot-swaps the active Config snapshot read by status and session creation endpoints.
func (s *Server) UpdateConfig(cfg *config.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = cfg
}

func (s *Server) currentConfig() *config.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// BoundAgentHTTP returns the actual TCP address bound for the agent HTTP listener (useful when port 0 is used).
func (s *Server) BoundAgentHTTP() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.boundAgentHTTP
}

// Start binds all configured listeners, launches the PID reaper, and starts serving in background goroutines.
func (s *Server) Start(ctx context.Context, reapInterval time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	agentHandler := s.AgentHandler()
	adminHandler := s.AdminHandler()

	runCtx, cancelBase := context.WithCancel(ctx)
	s.cancelBase = cancelBase
	baseCtx := func(net.Listener) context.Context { return runCtx }

	// 1. Admin Unix socket (0600, always required).
	adminLn, err := listenUnix(s.cfg.AdminSocket, 0o600)
	if err != nil {
		return fmt.Errorf("listen admin socket %s: %w", s.cfg.AdminSocket, err)
	}
	s.listeners = append(s.listeners, adminLn)
	s.socketPaths = append(s.socketPaths, s.cfg.AdminSocket)
	adminSrv := &http.Server{
		Handler:           adminHandler,
		BaseContext:       baseCtx,
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.httpServers = append(s.httpServers, adminSrv)

	// 2. Agent Unix socket (0600, optional if AgentHTTP is set).
	if s.cfg.AgentSocket != "" {
		agentUnixLn, err := listenUnix(s.cfg.AgentSocket, 0o600)
		if err != nil {
			s.cleanupLocked()
			return fmt.Errorf("listen agent socket %s: %w", s.cfg.AgentSocket, err)
		}
		s.listeners = append(s.listeners, agentUnixLn)
		s.socketPaths = append(s.socketPaths, s.cfg.AgentSocket)
		agentUnixSrv := &http.Server{
			Handler:           agentHandler,
			BaseContext:       baseCtx,
			ReadHeaderTimeout: 10 * time.Second,
		}
		s.httpServers = append(s.httpServers, agentUnixSrv)
	}

	// 3. Optional Agent HTTP loopback listener.
	if s.cfg.AgentHTTP != "" {
		if err := validateLoopbackAddr(s.cfg.AgentHTTP); err != nil {
			s.cleanupLocked()
			return err
		}
		agentTCPLn, err := net.Listen("tcp", s.cfg.AgentHTTP)
		if err != nil {
			s.cleanupLocked()
			return fmt.Errorf("listen agent http %s: %w", s.cfg.AgentHTTP, err)
		}
		s.boundAgentHTTP = agentTCPLn.Addr().String()
		s.listeners = append(s.listeners, agentTCPLn)
		agentTCPSrv := &http.Server{
			Handler:           agentHandler,
			BaseContext:       baseCtx,
			ReadHeaderTimeout: 10 * time.Second,
		}
		s.httpServers = append(s.httpServers, agentTCPSrv)
	}

	s.mgr.StartReaper(ctx, reapInterval)

	for i, srv := range s.httpServers {
		ln := s.listeners[i]
		go func(server *http.Server, listener net.Listener) {
			_ = server.Serve(listener)
		}(srv, ln)
	}

	return nil
}

// Shutdown gracefully stops all HTTP servers and removes Unix socket files.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	servers := append([]*http.Server(nil), s.httpServers...)
	sockets := append([]string(nil), s.socketPaths...)
	cancelBase := s.cancelBase
	shutdownCh := s.shutdownCh
	s.httpServers = nil
	s.listeners = nil
	s.socketPaths = nil
	s.cancelBase = nil
	s.shutdownCh = nil
	s.mu.Unlock()

	if shutdownCh != nil {
		close(shutdownCh)
	}
	if cancelBase != nil {
		cancelBase()
	}

	var firstErr error
	for _, srv := range servers {
		srv.SetKeepAlivesEnabled(false)
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	for _, sock := range sockets {
		_ = os.Remove(sock)
	}
	return firstErr
}

func (s *Server) cleanupLocked() {
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	for _, sock := range s.socketPaths {
		_ = os.Remove(sock)
	}
	s.listeners = nil
	s.httpServers = nil
	s.socketPaths = nil
}

// AgentHandler returns the HTTP handler for the Agent Plane (shared by agent.sock and loopback TCP).
func (s *Server) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/{provider}/{profile}", s.handleAgentCredential)
	return mux
}

func (s *Server) handleAgentCredential(w http.ResponseWriter, r *http.Request) {
	provName := r.PathValue("provider")
	profile := r.PathValue("profile")

	token := extractToken(r)
	sess, err := s.mgr.Authenticate(token)
	if err != nil {
		s.mgr.RecordAudit(session.AuditEvent{
			Event:    "auth_failed",
			Provider: provName,
			Profile:  profile,
			Decision: "deny",
			Reason:   "invalid or missing token",
		})
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	prov, ok := s.registry.Get(provName)
	if !ok {
		s.mgr.RecordAudit(session.AuditEvent{
			Event:     "cred_denied",
			SessionID: sess.ID,
			Label:     sess.Label,
			Provider:  provName,
			Profile:   profile,
			Decision:  "deny",
			Reason:    "unknown provider",
		})
		writeError(w, http.StatusNotFound, fmt.Sprintf("unknown provider %q", provName))
		return
	}

	if _, ok := prov.Profile(profile); !ok {
		s.mgr.RecordAudit(session.AuditEvent{
			Event:     "cred_denied",
			SessionID: sess.ID,
			Label:     sess.Label,
			Provider:  provName,
			Profile:   profile,
			Decision:  "deny",
			Reason:    "unknown profile",
		})
		writeError(w, http.StatusNotFound, fmt.Sprintf("unknown profile %q", profile))
		return
	}

	policy, reason, err := s.mgr.Authorize(sess.ID, provName, profile)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "session no longer active")
		return
	}

	switch policy {
	case config.PolicyAllow:
		// proceed
	case config.PolicyAsk:
		allowed, askReason, askErr := s.mgr.WaitForApproval(r.Context(), sess.ID, provName, profile)
		if !allowed {
			msg := askReason
			if msg == "" && askErr != nil {
				msg = askErr.Error()
			}
			s.mgr.RecordAudit(session.AuditEvent{
				Event:     "cred_denied",
				SessionID: sess.ID,
				Label:     sess.Label,
				Provider:  provName,
				Profile:   profile,
				Decision:  "deny",
				Reason:    msg,
			})
			writeError(w, http.StatusForbidden, "access denied: "+msg)
			return
		}
	default:
		s.mgr.RecordAudit(session.AuditEvent{
			Event:     "cred_denied",
			SessionID: sess.ID,
			Label:     sess.Label,
			Provider:  provName,
			Profile:   profile,
			Decision:  "deny",
			Reason:    reason,
		})
		writeError(w, http.StatusForbidden, "access denied: "+reason)
		return
	}

	resource := strings.TrimSpace(r.URL.Query().Get("resource"))
	if resource == "" {
		resource = strings.TrimSpace(r.URL.Query().Get("scope"))
	}

	var cred *provider.Credential
	if rp, ok := prov.(provider.ResourceProvider); ok && resource != "" {
		cred, err = rp.GetWithResource(r.Context(), profile, resource)
	} else {
		cred, err = prov.Get(r.Context(), profile)
	}
	if err != nil {
		switch {
		case errors.Is(err, provider.ErrCredentialDenied):
			s.mgr.RecordAudit(session.AuditEvent{
				Event:     "cred_denied",
				SessionID: sess.ID,
				Label:     sess.Label,
				Provider:  provName,
				Profile:   profile,
				Decision:  "deny",
				Reason:    "deny_credentials guard",
				Error:     err.Error(),
			})
			writeError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, provider.ErrUnknownProfile):
			writeError(w, http.StatusNotFound, err.Error())
		default:
			s.mgr.RecordAudit(session.AuditEvent{
				Event:     "cred_error",
				SessionID: sess.ID,
				Label:     sess.Label,
				Provider:  provName,
				Profile:   profile,
				Decision:  "error",
				Error:     err.Error(),
			})
			s.mu.RLock()
			hook := s.credErrHook
			s.mu.RUnlock()
			if hook != nil {
				hook(sess, provName, profile, err)
			}
			writeError(w, http.StatusBadGateway, err.Error())
		}
		return
	}

	s.mgr.RecordAudit(session.AuditEvent{
		Event:     "cred_issued",
		SessionID: sess.ID,
		Label:     sess.Label,
		Provider:  provName,
		Profile:   profile,
		Decision:  "allow",
		Reason:    reason,
	})
	writeJSON(w, http.StatusOK, cred)
}

// AdminHandler returns the HTTP handler for the Admin Plane (exposed ONLY on admin.sock).
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/v1/status", s.handleAdminStatus)
	mux.HandleFunc("GET /admin/v1/profiles", s.handleAdminProfiles)
	mux.HandleFunc("GET /admin/v1/sessions", s.handleAdminListSessions)
	mux.HandleFunc("POST /admin/v1/sessions", s.handleAdminCreateSession)
	mux.HandleFunc("DELETE /admin/v1/sessions/{ref}", s.handleAdminDeleteSession)
	mux.HandleFunc("POST /admin/v1/sessions/{ref}/grant", s.handleAdminGrant)
	mux.HandleFunc("POST /admin/v1/sessions/{ref}/revoke", s.handleAdminRevoke)
	mux.HandleFunc("POST /admin/v1/sessions/{ref}/pause", s.handleAdminPause)
	mux.HandleFunc("GET /admin/v1/asks", s.handleAdminListAsks)
	mux.HandleFunc("POST /admin/v1/asks/{id}", s.handleAdminResolveAsk)
	mux.HandleFunc("GET /admin/v1/logs", s.handleAdminLogs)
	mux.HandleFunc("GET /admin/v1/events", s.handleAdminEvents)
	mux.HandleFunc("POST /admin/v1/reload", s.handleAdminReload)
	return mux
}

func (s *Server) handleAdminReload(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	fn := s.reloadFn
	s.mu.RUnlock()
	if fn == nil {
		writeError(w, http.StatusNotImplemented, "live reload is not configured")
		return
	}
	cfg, err := fn()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"reloaded": true,
		"profiles": len(cfg.AWS.Profiles),
		"warnings": cfg.Warnings(),
	})
}

func (s *Server) handleAdminStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.currentConfig()
	var statuses []provider.StatusItem
	for _, p := range s.registry.All() {
		items, err := p.ListStatus(r.Context())
		if err != nil {
			statuses = append(statuses, provider.StatusItem{
				Provider: p.Name(),
				Name:     p.Name(),
				State:    "error",
				Message:  err.Error(),
			})
			continue
		}
		statuses = append(statuses, items...)
	}

	httpAddr := s.BoundAgentHTTP()
	if httpAddr == "" {
		httpAddr = cfg.AgentHTTP
	}

	writeJSON(w, http.StatusOK, StatusResponse{
		StartedAt:       s.startedAt,
		UptimeSeconds:   int64(time.Now().UTC().Round(0).Sub(s.startedAt).Seconds()),
		AgentSocket:     cfg.AgentSocket,
		AgentHTTP:       httpAddr,
		AdminSocket:     cfg.AdminSocket,
		SessionCount:    len(s.mgr.List()),
		PendingAskCount: len(s.mgr.ListAsks()),
		Warnings:        cfg.Warnings(),
		Providers:       statuses,
	})
}

func (s *Server) handleAdminProfiles(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.registry.AllProfiles())
}

func (s *Server) handleAdminListSessions(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.mgr.List())
}

func (s *Server) handleAdminCreateSession(w http.ResponseWriter, r *http.Request) {
	var req CreateSessionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request JSON: "+err.Error())
		return
	}

	var ttl time.Duration
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d < 0 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid ttl %q", req.TTL))
			return
		}
		ttl = d
	}

	res, err := s.mgr.Create(session.CreateRequest{
		Label:               req.Label,
		PID:                 req.PID,
		WorkDir:             req.WorkDir,
		Allow:               req.Allow,
		Ask:                 req.Ask,
		Deny:                req.Deny,
		TTL:                 ttl,
		DefaultProfile:      req.DefaultProfile,
		DefaultGCPProfile:   req.DefaultGCPProfile,
		DefaultAzureProfile: req.DefaultAzureProfile,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	cfg := s.currentConfig()
	httpAddr := s.BoundAgentHTTP()
	if httpAddr == "" {
		httpAddr = cfg.AgentHTTP
	}

	writeJSON(w, http.StatusCreated, CreateSessionResponse{
		Session:     res.Session,
		Token:       res.Token,
		Profiles:    s.registry.AllProfiles(),
		AgentSocket: cfg.AgentSocket,
		AgentHTTP:   httpAddr,
	})
}

func (s *Server) handleAdminDeleteSession(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("ref")
	sess, err := s.mgr.Delete(ref, "revoked by admin")
	if err != nil {
		writeSessionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleAdminGrant(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("ref")
	var req GrantRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request JSON: "+err.Error())
		return
	}
	prov, prof, err := session.ParseTarget(req.Target)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var ttl time.Duration
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d < 0 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid ttl %q", req.TTL))
			return
		}
		ttl = d
	}

	sess, grant, err := s.mgr.Grant(ref, prov, prof, req.Policy, ttl)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, GrantResponse{
		Session: sess,
		Grant:   grant,
	})
}

func (s *Server) handleAdminRevoke(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("ref")
	var req RevokeRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request JSON: "+err.Error())
			return
		}
	}

	if strings.TrimSpace(req.Target) == "" {
		sess, err := s.mgr.Delete(ref, "revoked by admin")
		if err != nil {
			writeSessionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sess)
		return
	}

	prov, prof, err := session.ParseTarget(req.Target)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, err := s.mgr.RevokeGrant(ref, prov, prof)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleAdminPause(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("ref")
	var req PauseRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request JSON: "+err.Error())
			return
		}
	}
	sess, err := s.mgr.SetPaused(ref, req.Paused)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleAdminListAsks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.mgr.ListAsks())
}

func (s *Server) handleAdminResolveAsk(w http.ResponseWriter, r *http.Request) {
	askID := r.PathValue("id")
	var req ResolveAskRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request JSON: "+err.Error())
		return
	}
	var ttl time.Duration
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d < 0 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid ttl %q", req.TTL))
			return
		}
		ttl = d
	}

	ask, err := s.mgr.ResolveAsk(askID, req.Decision, ttl)
	if err != nil {
		if errors.Is(err, session.ErrAskNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ask)
}

func (s *Server) handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	follow := r.URL.Query().Get("follow") == "1" || r.URL.Query().Get("follow") == "true"

	if !follow {
		writeJSON(w, http.StatusOK, s.mgr.RecentAudit(limit))
		return
	}

	ch, unsub := s.mgr.Subscribe()
	defer unsub()

	recent := s.mgr.RecentAudit(limit)
	s.streamNDJSON(w, r, recent, ch)
}

func (s *Server) handleAdminEvents(w http.ResponseWriter, r *http.Request) {
	ch, unsub := s.mgr.Subscribe()
	defer unsub()
	s.streamNDJSON(w, r, nil, ch)
}

func (s *Server) streamNDJSON(w http.ResponseWriter, r *http.Request, initial []session.AuditEvent, ch <-chan session.AuditEvent) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusOK)

	enc := json.NewEncoder(w)
	var lastID uint64
	for _, ev := range initial {
		if err := enc.Encode(ev); err != nil {
			return
		}
		lastID = ev.ID
	}
	flusher.Flush()

	s.mu.RLock()
	shutdownCh := s.shutdownCh
	s.mu.RUnlock()

	for {
		select {
		case <-shutdownCh:
			return
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if ev.ID <= lastID {
				continue
			}
			if err := enc.Encode(ev); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func listenUnix(sockPath string, perm os.FileMode) (net.Listener, error) {
	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir %s: %w", dir, err)
	}
	// Remove stale socket file if present.
	if info, err := os.Lstat(sockPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("path %s exists and is not a Unix socket", sockPath)
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, fmt.Errorf("remove stale socket %s: %w", sockPath, err)
		}
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, perm); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod socket %s: %w", sockPath, err)
	}
	return ln, nil
}

func validateLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid agent_http address %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("agent_http %q must bind a loopback address (e.g. 127.0.0.1:17492)", addr)
	}
	return nil
}

func extractToken(r *http.Request) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			return strings.TrimSpace(auth[7:])
		}
		return auth
	}
	for _, hdr := range []string{"X-Garm-Token", "X-IDENTITY-HEADER", "Secret"} {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			return v
		}
	}
	return ""
}

func writeSessionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, session.ErrSessionNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, session.ErrAmbiguousSession):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, ErrorResponse{Error: msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
