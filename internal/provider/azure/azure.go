package azure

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
	// DefaultResource is the Azure Resource Manager audience used when no resource is specified.
	DefaultResource      = "https://management.azure.com/"
	defaultRefreshBuffer = 3 * time.Minute
	defaultExecTimeout   = 25 * time.Second
)

type cacheEntry struct {
	cred      *provider.Credential
	fetchedAt time.Time
}

// Provider fetches short-lived Azure access tokens via host `az account get-access-token`,
// supporting per-resource caching, subscription/tenant/resource guards, and App Service MSI formatting.
type Provider struct {
	cfg   config.AzureConfig
	now   func() time.Time
	sf    singleflight.Group
	mu    sync.RWMutex
	cache map[string]cacheEntry
}

var _ provider.ResourceProvider = (*Provider)(nil)

// New creates an Azure Provider backed by cfg.
func New(cfg config.AzureConfig) *Provider {
	if cfg.AZBin == "" {
		cfg.AZBin = "az"
	}
	return &Provider{
		cfg:   cfg,
		now:   func() time.Time { return time.Now().UTC().Round(0) },
		cache: make(map[string]cacheEntry),
	}
}

// Name returns "azure".
func (p *Provider) Name() string {
	return "azure"
}

// Profiles returns sorted non-secret metadata for all configured Azure profiles.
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

// Profile looks up metadata for a single configured Azure profile.
func (p *Provider) Profile(name string) (provider.ProfileMeta, bool) {
	prof, ok := p.cfg.Profiles[name]
	if !ok {
		return provider.ProfileMeta{}, false
	}
	return p.profileMeta(name, prof), true
}

func (p *Provider) profileMeta(name string, prof config.AzureProfile) provider.ProfileMeta {
	denied, _ := p.cfg.IsProfileDenied(prof)
	return provider.ProfileMeta{
		Provider:     "azure",
		Name:         name,
		Subscription: prof.Subscription,
		Tenant:       prof.Tenant,
		Policy:       prof.Policy,
		MaxTTL:       prof.MaxTTL.Duration,
		Denied:       denied,
	}
}

// Invalidate drops cached tokens for profile (or all entries when profile == "").
func (p *Provider) Invalidate(profile string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if profile == "" {
		clear(p.cache)
		return
	}
	prefix := profile + "\x00"
	for k := range p.cache {
		if strings.HasPrefix(k, prefix) {
			delete(p.cache, k)
		}
	}
}

// Get fetches a token for the profile's default resource (usually ARM https://management.azure.com/).
func (p *Provider) Get(ctx context.Context, profile string) (*provider.Credential, error) {
	return p.GetWithResource(ctx, profile, "")
}

// GetWithResource fetches a short-lived Azure access token for the given virtual profile and resource audience.
func (p *Provider) GetWithResource(ctx context.Context, profile, resource string) (*provider.Credential, error) {
	prof, ok := p.cfg.Profiles[profile]
	if !ok {
		return nil, fmt.Errorf("%w: azure:%s", provider.ErrUnknownProfile, profile)
	}

	// Hard guard 1: subscription / tenant deny list.
	if denied, reason := p.cfg.IsProfileDenied(prof); denied {
		return nil, fmt.Errorf("%w: %s", provider.ErrCredentialDenied, reason)
	}

	res := normalizeResource(resource, prof.Resource)

	// Hard guard 2: optional per-profile allowed_resources restriction (e.g. block Key Vault).
	if !prof.IsResourceAllowed(res) {
		return nil, fmt.Errorf("%w: resource %q is not allowed by azure.profiles.%s.allowed_resources", provider.ErrCredentialDenied, res, profile)
	}

	cacheKey := profile + "\x00" + strings.TrimRight(strings.ToLower(res), "/")
	if cached := p.getCached(cacheKey); cached != nil {
		return p.withFreshExpiresIn(cached, res), nil
	}

	val, err, _ := p.sf.Do(cacheKey, func() (any, error) {
		if cached := p.getCached(cacheKey); cached != nil {
			return cached, nil
		}

		fetchCtx, cancel := context.WithTimeout(context.Background(), defaultExecTimeout)
		defer cancel()

		cred, err := p.fetchAZ(fetchCtx, prof, res)
		if err != nil {
			return nil, err
		}

		now := p.now()
		if cred.Expiration.After(now) {
			p.mu.Lock()
			p.cache[cacheKey] = cacheEntry{cred: cred, fetchedAt: now}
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
	return p.withFreshExpiresIn(val.(*provider.Credential), res), nil
}

func (p *Provider) getCached(key string) *provider.Credential {
	p.mu.RLock()
	entry, ok := p.cache[key]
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

func (p *Provider) withFreshExpiresIn(c *provider.Credential, res string) *provider.Credential {
	cp := *c
	if res != "" {
		cp.Resource = res
	}
	if !cp.Expiration.IsZero() {
		rem := int(cp.Expiration.Sub(p.now()).Seconds())
		if rem < 1 {
			rem = 1
		}
		cp.ExpiresIn = rem
		cp.ExpiresOn = strconv.FormatInt(cp.Expiration.Unix(), 10)
	}
	return &cp
}

func (p *Provider) fetchAZ(ctx context.Context, prof config.AzureProfile, resource string) (*provider.Credential, error) {
	args := []string{
		"account", "get-access-token",
		"--output", "json",
		"--only-show-errors",
		"--resource", resource,
	}
	if prof.Subscription != "" {
		args = append(args, "--subscription", prof.Subscription)
	}
	if prof.Tenant != "" {
		args = append(args, "--tenant", prof.Tenant)
	}

	stdout, stderr, err := runCmdEnv(ctx, p.azEnv(), p.cfg.AZBin, args...)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%w: az account get-access-token: %s", provider.ErrUpstream, msg)
	}

	return parseAZTokenJSON(stdout, resource, p.now())
}

func parseAZTokenJSON(data []byte, resource string, now time.Time) (*provider.Credential, error) {
	var raw struct {
		AccessToken     string          `json:"accessToken"`
		AccessTokenSnk  string          `json:"access_token"`
		ExpiresOnUnix   json.RawMessage `json:"expires_on"`
		ExpiresOnStr    string          `json:"expiresOn"`
		Subscription    string          `json:"subscription"`
		Tenant          string          `json:"tenant"`
		TokenType       string          `json:"tokenType"`
		TokenTypeSnk    string          `json:"token_type"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(data), &raw); err != nil {
		return nil, fmt.Errorf("%w: decode az token JSON: %v", provider.ErrUpstream, err)
	}

	tok := raw.AccessToken
	if tok == "" {
		tok = raw.AccessTokenSnk
	}
	if tok == "" {
		return nil, fmt.Errorf("%w: az token JSON missing accessToken", provider.ErrUpstream)
	}

	exp := parseAZExpiry(raw.ExpiresOnUnix, raw.ExpiresOnStr, now)
	tokType := raw.TokenType
	if tokType == "" {
		tokType = raw.TokenTypeSnk
	}
	if tokType == "" {
		tokType = "Bearer"
	}

	rem := int(exp.Sub(now).Seconds())
	if rem < 1 {
		rem = 1
	}

	return &provider.Credential{
		AccessToken:  tok,
		TokenType:    tokType,
		ExpiresIn:    rem,
		ExpiresOn:    strconv.FormatInt(exp.Unix(), 10),
		Expiration:   exp,
		Resource:     resource,
		Subscription: raw.Subscription,
		Tenant:       raw.Tenant,
	}, nil
}

func parseAZExpiry(unixRaw json.RawMessage, localStr string, now time.Time) time.Time {
	if len(unixRaw) > 0 {
		s := strings.Trim(strings.TrimSpace(string(unixRaw)), `"`)
		if sec, err := strconv.ParseInt(s, 10, 64); err == nil && sec > 0 {
			return time.Unix(sec, 0).UTC().Round(0)
		}
	}
	if localStr != "" {
		for _, layout := range []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02 15:04:05.999999",
			"2006-01-02 15:04:05",
		} {
			if parsed, err := time.ParseInLocation(layout, localStr, time.Local); err == nil {
				return parsed.UTC().Round(0)
			}
		}
	}
	return now.Add(55 * time.Minute)
}

// ListStatus queries `az account show --output json` when at least one Azure profile is configured.
func (p *Provider) ListStatus(ctx context.Context) ([]provider.StatusItem, error) {
	if len(p.cfg.Profiles) == 0 {
		return nil, nil
	}

	execCtx, cancel := context.WithTimeout(ctx, defaultExecTimeout)
	defer cancel()

	stdout, stderr, err := runCmdEnv(execCtx, p.azEnv(), p.cfg.AZBin, "account", "show", "--output", "json", "--only-show-errors")
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		lower := strings.ToLower(msg)
		state := "unreachable"
		if strings.Contains(lower, "az login") || strings.Contains(lower, "no subscriptions") || strings.Contains(lower, "aadsts") {
			state = "needs_login"
			msg = "needs az login"
		}
		return []provider.StatusItem{{
			Provider: "azure",
			Name:     "az",
			Kind:     "azure-cli",
			State:    state,
			Message:  msg,
		}}, nil
	}

	var acct struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		State    string `json:"state"`
		TenantID string `json:"tenantId"`
		User     struct {
			Name string `json:"name"`
		} `json:"user"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &acct); err != nil {
		return []provider.StatusItem{{
			Provider: "azure",
			Name:     "az",
			Kind:     "azure-cli",
			State:    "error",
			Message:  fmt.Sprintf("parse az account show: %v", err),
		}}, nil
	}

	name := acct.Name
	if name == "" {
		name = acct.ID
	}
	if name == "" {
		name = "az"
	}
	detail := acct.User.Name
	if acct.TenantID != "" {
		if detail != "" {
			detail += " (tenant " + acct.TenantID + ")"
		} else {
			detail = "tenant " + acct.TenantID
		}
	}

	return []provider.StatusItem{{
		Provider: "azure",
		Name:     name,
		Kind:     "azure-cli",
		State:    "valid",
		Message:  detail,
	}}, nil
}

func (p *Provider) azEnv() []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		key, _, _ := strings.Cut(kv, "=")
		// Never let agent-side Managed Identity / ARM env vars leak back into host `az` calls.
		if key == "IDENTITY_ENDPOINT" ||
			key == "IDENTITY_HEADER" ||
			key == "MSI_ENDPOINT" ||
			key == "MSI_SECRET" ||
			strings.HasPrefix(key, "ARM_") ||
			strings.HasPrefix(key, "AZURE_CLIENT_") {
			continue
		}
		if p.cfg.AzureConfigDir != "" && key == "AZURE_CONFIG_DIR" {
			continue
		}
		out = append(out, kv)
	}
	if p.cfg.AzureConfigDir != "" {
		out = append(out, "AZURE_CONFIG_DIR="+p.cfg.AzureConfigDir)
	}
	return out
}

func normalizeResource(requested, profileDefault string) string {
	res := strings.TrimSpace(requested)
	if res == "" {
		res = strings.TrimSpace(profileDefault)
	}
	if res == "" {
		res = DefaultResource
	}
	// Strip Entra v2 `/.default` scope suffix so `--resource` works cleanly with `az account get-access-token`.
	res = strings.TrimSuffix(res, "/.default")
	return res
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
