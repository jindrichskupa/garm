package provider

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/jindrichskupa/garm/internal/config"
)

var (
	// ErrUnknownProvider indicates that the requested cloud provider is not registered.
	ErrUnknownProvider = errors.New("unknown provider")
	// ErrUnknownProfile indicates that the requested profile does not exist in config.
	ErrUnknownProfile = errors.New("unknown profile")
	// ErrCredentialDenied indicates that the underlying credential is blocked by deny_credentials.
	ErrCredentialDenied = errors.New("credential denied by policy")
	// ErrUpstream indicates a failure communicating with the upstream credential source (e.g. credsd).
	ErrUpstream = errors.New("upstream credential provider error")
)

// Credential represents a short-lived credential formatted for AWS credential_process
// or OAuth2 / GCP access tokens.
type Credential struct {
	// AWS credential_process fields
	Version         int       `json:"Version,omitempty"`
	AccessKeyID     string    `json:"AccessKeyId,omitempty"`
	SecretAccessKey string    `json:"SecretAccessKey,omitempty"`
	SessionToken    string    `json:"SessionToken,omitempty"`
	Expiration      time.Time `json:"Expiration,omitzero"`

	// OAuth2 / GCP / Azure fields
	AccessToken  string `json:"access_token,omitempty"`
	TokenType    string `json:"token_type,omitempty"`
	ExpiresIn    int    `json:"expires_in,omitempty"`
	ExpiresOn    string `json:"expires_on,omitempty"`
	Resource     string `json:"resource,omitempty"`
	Project      string `json:"project,omitempty"`
	Account      string `json:"account,omitempty"`
	Subscription string `json:"subscription,omitempty"`
	Tenant       string `json:"tenant,omitempty"`
}

// ProfileMeta exposes non-secret metadata for a configured virtual profile.
type ProfileMeta struct {
	Provider     string        `json:"provider"`
	Name         string        `json:"name"`
	Region       string        `json:"region,omitempty"`
	Project      string        `json:"project,omitempty"`
	Account      string        `json:"account,omitempty"`
	Subscription string        `json:"subscription,omitempty"`
	Tenant       string        `json:"tenant,omitempty"`
	Policy       config.Policy `json:"policy,omitempty"`
	MaxTTL       time.Duration `json:"max_ttl,omitempty"`
	Denied       bool          `json:"denied,omitempty"`
}

// StatusItem describes the health/expiration state of an upstream credential source.
type StatusItem struct {
	Provider  string    `json:"provider"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind,omitempty"`
	State     string    `json:"state"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	Message   string    `json:"message,omitempty"`
}

// Provider is the cloud-agnostic credential provider interface implemented by aws, gcp, and azure.
type Provider interface {
	Name() string
	Get(ctx context.Context, profile string) (*Credential, error)
	ListStatus(ctx context.Context) ([]StatusItem, error)
	Profiles() []ProfileMeta
	Profile(name string) (ProfileMeta, bool)
	Invalidate(profile string)
}

// ResourceProvider is an optional extension implemented by providers (such as Azure)
// whose token requests can target different resource audiences (e.g. ARM, Storage, Key Vault).
type ResourceProvider interface {
	Provider
	GetWithResource(ctx context.Context, profile, resource string) (*Credential, error)
}

// Registry holds all registered cloud providers and supports live hot-swapping on config reload.
type Registry struct {
	mu        sync.RWMutex
	providers map[string]Provider
}

// NewRegistry constructs a Registry from the given providers.
func NewRegistry(ps ...Provider) *Registry {
	r := &Registry{providers: make(map[string]Provider, len(ps))}
	for _, p := range ps {
		r.providers[p.Name()] = p
	}
	return r
}

// Set replaces or registers a provider by name (used on live config reload).
func (r *Registry) Set(p Provider) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providers[p.Name()] = p
}

// Get returns the provider with the given name.
func (r *Registry) Get(name string) (Provider, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[name]
	return p, ok
}

// Names returns all registered provider names sorted alphabetically.
func (r *Registry) Names() []string {
	r.mu.RLock()
	names := make([]string, 0, len(r.providers))
	for name := range r.providers {
		names = append(names, name)
	}
	r.mu.RUnlock()
	sort.Strings(names)
	return names
}

// All returns all providers sorted by name.
func (r *Registry) All() []Provider {
	r.mu.RLock()
	names := make([]string, 0, len(r.providers))
	for name := range r.providers {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]Provider, 0, len(names))
	for _, name := range names {
		out = append(out, r.providers[name])
	}
	r.mu.RUnlock()
	return out
}

// AllProfiles returns metadata for every profile across all providers.
func (r *Registry) AllProfiles() []ProfileMeta {
	var out []ProfileMeta
	for _, p := range r.All() {
		out = append(out, p.Profiles()...)
	}
	return out
}
