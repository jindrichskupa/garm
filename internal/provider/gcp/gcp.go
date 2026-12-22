package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/provider"
)

const (
	defaultTokenLifetime = 1 * time.Hour
	defaultRefreshBuffer = 5 * time.Minute
	defaultExecTimeout   = 20 * time.Second
)

type cacheEntry struct {
	cred      *provider.Credential
	fetchedAt time.Time
}

// Provider fetches short-lived Google Cloud OAuth2 access tokens via host `gcloud`,
// supporting service-account impersonation, deny guards, and singleflight caching.
type Provider struct {
	cfg   config.GCPConfig
	now   func() time.Time
	sf    singleflight.Group
	mu    sync.RWMutex
	cache map[string]cacheEntry
}

// New creates a GCP Provider backed by cfg.
func New(cfg config.GCPConfig) *Provider {
	if cfg.GCloudBin == "" {
		cfg.GCloudBin = "gcloud"
	}
	return &Provider{
		cfg:   cfg,
		now:   func() time.Time { return time.Now().UTC().Round(0) },
		cache: make(map[string]cacheEntry),
	}
}

// Name returns "gcp".
func (p *Provider) Name() string {
	return "gcp"
}

// Profiles returns sorted non-secret metadata for all configured GCP profiles.
func (p *Provider) Profiles() []provider.ProfileMeta {
	names := make([]string, 0, len(p.cfg.Profiles))
	for name := range p.cfg.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]provider.ProfileMeta, 0, len(names))
	for _, name := range names {
		out = append(out, p.profileMeta(name, p.cfg.Profiles[name]))
	}
	return out
}

// Profile looks up metadata for a single configured GCP profile.
func (p *Provider) Profile(name string) (provider.ProfileMeta, bool) {
	prof, ok := p.cfg.Profiles[name]
	if !ok {
		return provider.ProfileMeta{}, false
	}
	return p.profileMeta(name, prof), true
}

func (p *Provider) profileMeta(name string, prof config.GCPProfile) provider.ProfileMeta {
	denied, _ := p.cfg.IsProfileDenied(prof)
	account := prof.ImpersonateServiceAccount
	if account == "" {
		account = prof.Account
	}
	return provider.ProfileMeta{
		Provider: "gcp",
		Name:     name,
		Project:  prof.Project,
		Account:  account,
		Policy:   prof.Policy,
		MaxTTL:   prof.MaxTTL.Duration,
		Denied:   denied,
	}
}

// Invalidate drops a cached token entry (or all entries when profile == "").
func (p *Provider) Invalidate(profile string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if profile == "" {
		clear(p.cache)
		return
	}
	delete(p.cache, profile)
}

// Get returns a short-lived GCP OAuth2 access token for the virtual profile name.
func (p *Provider) Get(ctx context.Context, profile string) (*provider.Credential, error) {
	prof, ok := p.cfg.Profiles[profile]
	if !ok {
		return nil, fmt.Errorf("%w: gcp:%s", provider.ErrUnknownProfile, profile)
	}

	// Hard guard: never mint tokens for denied projects or service accounts.
	if denied, reason := p.cfg.IsProfileDenied(prof); denied {
		return nil, fmt.Errorf("%w: %s", provider.ErrCredentialDenied, reason)
	}

	if cached := p.getCached(profile); cached != nil {
		return p.withFreshExpiresIn(cached), nil
	}

	val, err, _ := p.sf.Do(profile, func() (any, error) {
		if cached := p.getCached(profile); cached != nil {
			return cached, nil
		}

		fetchCtx, cancel := context.WithTimeout(context.Background(), defaultExecTimeout)
		defer cancel()

		cred, err := p.fetchGCloud(fetchCtx, prof)
		if err != nil {
			return nil, err
		}

		now := p.now()
		if cred.Expiration.After(now) {
			p.mu.Lock()
			p.cache[profile] = cacheEntry{cred: cred, fetchedAt: now}
			p.mu.Unlock()
		}
		return cred, nil
	})
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return p.withFreshExpiresIn(val.(*provider.Credential)), nil
}

func (p *Provider) getCached(profile string) *provider.Credential {
	p.mu.RLock()
	entry, ok := p.cache[profile]
	p.mu.RUnlock()
	if !ok || entry.cred == nil {
		return nil
	}
	now := p.now()
	if entry.cred.Expiration.IsZero() || !entry.cred.Expiration.After(now) {
		return nil
	}

	lifetime := entry.cred.Expiration.Sub(entry.fetchedAt)
	buf := defaultRefreshBuffer
	if quarter := lifetime / 4; quarter < buf {
		buf = quarter
	}
	if !now.Add(buf).Before(entry.cred.Expiration) {
		return nil
	}
	return entry.cred
}

func (p *Provider) withFreshExpiresIn(c *provider.Credential) *provider.Credential {
	cp := *c
	if !cp.Expiration.IsZero() {
		rem := int(cp.Expiration.Sub(p.now()).Seconds())
		if rem < 1 {
			rem = 1
		}
		cp.ExpiresIn = rem
	}
	return &cp
}

func (p *Provider) fetchGCloud(ctx context.Context, prof config.GCPProfile) (*provider.Credential, error) {
	args := []string{"auth", "print-access-token", "--quiet"}
	if prof.Account != "" {
		args = append(args, "--account", prof.Account)
	}
	if prof.Project != "" {
		args = append(args, "--project", prof.Project)
	}
	if prof.ImpersonateServiceAccount != "" {
		args = append(args, "--impersonate-service-account", prof.ImpersonateServiceAccount)
		if prof.Lifetime.Duration > 0 {
			secs := int(prof.Lifetime.Duration.Seconds())
			if secs < 1 {
				secs = 1
			}
			args = append(args, "--lifetime", strconv.Itoa(secs)+"s")
		}
	}
	if len(prof.Scopes) > 0 {
		args = append(args, "--scopes", strings.Join(prof.Scopes, ","))
	}

	stdout, stderr, err := runCmdEnv(ctx, p.gcloudEnv(), p.cfg.GCloudBin, args...)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%w: gcloud auth print-access-token: %s", provider.ErrUpstream, msg)
	}

	now := p.now()
	lifetime := prof.Lifetime.Duration
	if lifetime <= 0 {
		lifetime = defaultTokenLifetime
	}

	token, exp, err := parseGCloudToken(stdout, now, lifetime)
	if err != nil {
		return nil, err
	}

	account := prof.ImpersonateServiceAccount
	if account == "" {
		account = prof.Account
	}

	rem := int(exp.Sub(now).Seconds())
	if rem < 1 {
		rem = 1
	}

	return &provider.Credential{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   rem,
		Expiration:  exp,
		Project:     prof.Project,
		Account:     account,
	}, nil
}

func parseGCloudToken(stdout []byte, now time.Time, fallbackLifetime time.Duration) (string, time.Time, error) {
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 {
		return "", time.Time{}, fmt.Errorf("%w: gcloud returned empty access token", provider.ErrUpstream)
	}

	if trimmed[0] == '{' {
		var raw struct {
			Token       string `json:"token"`
			AccessToken string `json:"access_token"`
			TokenExpiry string `json:"token_expiry"`
			Expiry      string `json:"expiry"`
			ExpiresIn   int    `json:"expires_in"`
		}
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return "", time.Time{}, fmt.Errorf("%w: decode gcloud token JSON: %v", provider.ErrUpstream, err)
		}
		tok := raw.Token
		if tok == "" {
			tok = raw.AccessToken
		}
		if tok == "" {
			return "", time.Time{}, fmt.Errorf("%w: gcloud JSON missing token", provider.ErrUpstream)
		}
		exp := now.Add(fallbackLifetime)
		expStr := raw.TokenExpiry
		if expStr == "" {
			expStr = raw.Expiry
		}
		if expStr != "" {
			for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
				if parsed, err := time.Parse(layout, expStr); err == nil {
					exp = parsed.UTC().Round(0)
					break
				}
			}
		} else if raw.ExpiresIn > 0 {
			exp = now.Add(time.Duration(raw.ExpiresIn) * time.Second)
		}
		return tok, exp, nil
	}

	// Plain-text output: take the last non-empty line (gcloud may print warnings to stderr, token to stdout).
	lines := strings.Split(string(trimmed), "\n")
	tok := strings.TrimSpace(lines[len(lines)-1])
	if tok == "" || strings.ContainsAny(tok, " \t") {
		return "", time.Time{}, fmt.Errorf("%w: unexpected gcloud token output", provider.ErrUpstream)
	}
	return tok, now.Add(fallbackLifetime), nil
}

// ListStatus queries `gcloud auth list --format=json` when at least one GCP profile is configured.
func (p *Provider) ListStatus(ctx context.Context) ([]provider.StatusItem, error) {
	if len(p.cfg.Profiles) == 0 {
		return nil, nil
	}

	execCtx, cancel := context.WithTimeout(ctx, defaultExecTimeout)
	defer cancel()

	stdout, stderr, err := runCmdEnv(execCtx, p.gcloudEnv(), p.cfg.GCloudBin, "auth", "list", "--format=json", "--quiet")
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return []provider.StatusItem{{
			Provider: "gcp",
			Name:     "gcloud",
			Kind:     "gcloud",
			State:    "unreachable",
			Message:  msg,
		}}, nil
	}

	var accounts []struct {
		Account string `json:"account"`
		Status  string `json:"status"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &accounts); err != nil {
		return []provider.StatusItem{{
			Provider: "gcp",
			Name:     "gcloud",
			Kind:     "gcloud",
			State:    "error",
			Message:  fmt.Sprintf("parse gcloud auth list: %v", err),
		}}, nil
	}

	if len(accounts) == 0 {
		return []provider.StatusItem{{
			Provider: "gcp",
			Name:     "gcloud",
			Kind:     "gcloud",
			State:    "needs_login",
			Message:  "needs gcloud auth login",
		}}, nil
	}

	items := make([]provider.StatusItem, 0, len(accounts))
	for _, a := range accounts {
		state := "configured"
		if strings.EqualFold(a.Status, "ACTIVE") {
			state = "valid"
		}
		items = append(items, provider.StatusItem{
			Provider: "gcp",
			Name:     a.Account,
			Kind:     "gcloud",
			State:    state,
		})
	}
	return items, nil
}

func (p *Provider) gcloudEnv() []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		key, _, _ := strings.Cut(kv, "=")
		// Never let agent-side metadata or token env vars leak back into host gcloud calls.
		if strings.HasPrefix(key, "GCE_METADATA_") ||
			key == "GOOGLE_OAUTH_ACCESS_TOKEN" ||
			key == "CLOUDSDK_AUTH_ACCESS_TOKEN" {
			continue
		}
		if p.cfg.GCloudConfigDir != "" && key == "CLOUDSDK_CONFIG" {
			continue
		}
		out = append(out, kv)
	}
	if p.cfg.GCloudConfigDir != "" {
		out = append(out, "CLOUDSDK_CONFIG="+p.cfg.GCloudConfigDir)
	}
	return out
}

func runCmdEnv(ctx context.Context, env []string, bin string, args ...string) ([]byte, string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if env != nil {
		cmd.Env = env
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.String(), err
}
