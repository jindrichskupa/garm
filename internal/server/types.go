package server

import (
	"time"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/provider"
	"github.com/jindrichskupa/garm/internal/session"
)

// ErrorResponse is the standard JSON error envelope returned by both agent and admin APIs.
type ErrorResponse struct {
	Error string `json:"error"`
}

// CreateSessionRequest is the JSON payload for POST /admin/v1/sessions.
type CreateSessionRequest struct {
	Label               string   `json:"label"`
	PID                 int      `json:"pid,omitempty"`
	WorkDir             string   `json:"work_dir,omitempty"`
	Allow               []string `json:"allow,omitempty"`
	Ask                 []string `json:"ask,omitempty"`
	Deny                []string `json:"deny,omitempty"`
	TTL                 string   `json:"ttl,omitempty"`
	DefaultProfile      string   `json:"default_profile,omitempty"`
	DefaultGCPProfile   string   `json:"default_gcp_profile,omitempty"`
	DefaultAzureProfile string   `json:"default_azure_profile,omitempty"`
}

// CreateSessionResponse is returned by POST /admin/v1/sessions.
type CreateSessionResponse struct {
	Session     *session.Session       `json:"session"`
	Token       string                 `json:"token"`
	Profiles    []provider.ProfileMeta `json:"profiles"`
	AgentSocket string                 `json:"agent_socket,omitempty"`
	AgentHTTP   string                 `json:"agent_http,omitempty"`
}

// GrantRequest is the JSON payload for POST /admin/v1/sessions/{ref}/grant.
type GrantRequest struct {
	Target string        `json:"target"`
	Policy config.Policy `json:"policy,omitempty"`
	TTL    string        `json:"ttl,omitempty"`
}

// GrantResponse is returned by POST /admin/v1/sessions/{ref}/grant.
type GrantResponse struct {
	Session *session.Session `json:"session"`
	Grant   *session.Grant   `json:"grant"`
}

// RevokeRequest is the JSON payload for POST /admin/v1/sessions/{ref}/revoke.
type RevokeRequest struct {
	Target string `json:"target,omitempty"`
}

// PauseRequest is the JSON payload for POST /admin/v1/sessions/{ref}/pause.
type PauseRequest struct {
	Paused *bool `json:"paused,omitempty"`
}

// ResolveAskRequest is the JSON payload for POST /admin/v1/asks/{id}.
type ResolveAskRequest struct {
	Decision session.AskDecision `json:"decision"`
	TTL      string              `json:"ttl,omitempty"`
}

// StatusResponse is returned by GET /admin/v1/status.
type StatusResponse struct {
	StartedAt       time.Time             `json:"started_at"`
	UptimeSeconds   int64                 `json:"uptime_seconds"`
	AgentSocket     string                `json:"agent_socket,omitempty"`
	AgentHTTP       string                `json:"agent_http,omitempty"`
	AdminSocket     string                `json:"admin_socket"`
	SessionCount    int                   `json:"session_count"`
	PendingAskCount int                   `json:"pending_ask_count"`
	Warnings        []string              `json:"warnings,omitempty"`
	Providers       []provider.StatusItem `json:"providers,omitempty"`
}
