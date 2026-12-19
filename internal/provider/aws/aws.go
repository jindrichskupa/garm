package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/provider"
)

const (
	defaultRefreshBuffer  = 2 * time.Minute
	staticCredCacheWindow = 30 * time.Second
	defaultExecTimeout    = 20 * time.Second
)

type cacheEntry struct {
	cred      *provider.Credential
	fetchedAt time.Time
}

// Provider fetches AWS credentials via credsd (with --agentic) or aws-cli, with singleflight caching.
type Provider struct {
	cfg   config.AWSConfig
	now   func() time.Time
	sf    singleflight.Group
	mu    sync.RWMutex
	cache map[string]cacheEntry
}

// New creates an AWS Provider backed by cfg.
func New(cfg config.AWSConfig) *Provider {
	if cfg.Backend == "" {
		cfg.Backend = "credsd"
	}
	if cfg.CredsBin == "" {
		cfg.CredsBin = "creds"
	}
	if cfg.AWSBin == "" {
		cfg.AWSBin = "aws"
	}
	return &Provider{
		cfg:   cfg,
		now:   func() time.Time { return time.Now().UTC().Round(0) },
		cache: make(map[string]cacheEntry),
	}
}

// Name returns "aws".
func (p *Provider) Name() string {
	return "aws"
}

// Profiles returns sorted non-secret metadata for all configured AWS profiles.
func (p *Provider) Profiles() []provider.ProfileMeta {
	names := make([]string, 0, len(p.cfg.Profiles))
	for name := range p.cfg.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]provider.ProfileMeta, 0, len(names))
	for _, name := range names {
		prof := p.cfg.Profiles[name]
		out = append(out, p.profileMeta(name, prof))
	}
	return out
}

// Profile looks up metadata for a single configured AWS profile.
func (p *Provider) Profile(name string) (provider.ProfileMeta, bool) {
	prof, ok := p.cfg.Profiles[name]
	if !ok {
		return provider.ProfileMeta{}, false
	}
	return p.profileMeta(name, prof), true
}

func (p *Provider) profileMeta(name string, prof config.AWSProfile) provider.ProfileMeta {
	return provider.ProfileMeta{
		Provider: "aws",
		Name:     name,
		Region:   prof.Region,
		Policy:   prof.Policy,
		MaxTTL:   prof.MaxTTL.Duration,
		Denied:   p.cfg.IsCredentialDenied(prof.Credential),
	}
}

// Invalidate drops a cached credential entry (or all entries when profile == "").
func (p *Provider) Invalidate(profile string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if profile == "" {
		clear(p.cache)
		return
	}
	delete(p.cache, profile)
}

// Get returns short-lived AWS credentials for the virtual profile name, using singleflight + expiration cache.
func (p *Provider) Get(ctx context.Context, profile string) (*provider.Credential, error) {
	prof, ok := p.cfg.Profiles[profile]
	if !ok {
		return nil, fmt.Errorf("%w: aws:%s", provider.ErrUnknownProfile, profile)
	}

	// Hard guard: never ask credsd or aws-cli for a denied credential.
	if denied, pat := p.cfg.MatchDeniedCredential(prof.Credential); denied {
		return nil, fmt.Errorf("%w: credential %q matches deny_credentials pattern %q", provider.ErrCredentialDenied, prof.Credential, pat)
	}

	if cached := p.getCached(profile); cached != nil {
		return cloneCred(cached), nil
	}

	// Deduplicate concurrent fetches for the same profile.
	// Use a detached timeout context so one cancelled caller doesn't abort other waiters sharing the fetch.
	val, err, _ := p.sf.Do(profile, func() (any, error) {
		if cached := p.getCached(profile); cached != nil {
			return cached, nil
		}

		fetchCtx, cancel := context.WithTimeout(context.Background(), defaultExecTimeout)
		defer cancel()

		var (
			cred *provider.Credential
			err  error
		)
		switch p.cfg.EffectiveBackend(prof) {
		case "credsd":
			cred, err = p.fetchCredsd(fetchCtx, prof)
		case "aws-cli":
			cred, err = p.fetchAWSCLI(fetchCtx, prof)
		default:
			return nil, fmt.Errorf("%w: unsupported aws backend %q", provider.ErrUpstream, p.cfg.EffectiveBackend(prof))
		}
		if err != nil {
			return nil, err
		}

		now := p.now()
		if cred.Expiration.IsZero() || cred.Expiration.After(now) {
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
	return cloneCred(val.(*provider.Credential)), nil
}

func (p *Provider) getCached(profile string) *provider.Credential {
	p.mu.RLock()
	entry, ok := p.cache[profile]
	p.mu.RUnlock()
	if !ok || entry.cred == nil {
		return nil
	}
	now := p.now()
	if entry.cred.Expiration.IsZero() {
		// Static credentials (no STS expiration): cache briefly to avoid spawning aws CLI repeatedly.
		if now.Sub(entry.fetchedAt) < staticCredCacheWindow {
			return entry.cred
		}
		return nil
	}
	if !entry.cred.Expiration.After(now) {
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

func (p *Provider) fetchCredsd(ctx context.Context, prof config.AWSProfile) (*provider.Credential, error) {
	args := []string{
		"get",
		"--credential", prof.Credential,
		"--agentic",
		"--format", "credential-process",
		"-q",
	}
	if prof.Account != "" && prof.Role != "" {
		args = append(args, "--account", prof.Account, "--role", prof.Role)
	}
	if prof.SessionPolicyFile != "" {
		if _, err := os.Stat(prof.SessionPolicyFile); err != nil {
			return nil, fmt.Errorf("%w: session_policy_file %s: %v", provider.ErrUpstream, prof.SessionPolicyFile, err)
		}
		args = append(args, "--policy", "file://"+prof.SessionPolicyFile)
	} else if prof.SessionPolicy != "" {
		args = append(args, "--policy", prof.SessionPolicy)
	}
	if p.cfg.CredsSocket != "" {
		args = append(args, "--socket", p.cfg.CredsSocket)
	}

	stdout, stderr, err := runCmd(ctx, p.cfg.CredsBin, args...)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%w: creds get %s: %s", provider.ErrUpstream, prof.Credential, msg)
	}

	return parseCredentialProcessJSON(stdout)
}

func (p *Provider) fetchAWSCLI(ctx context.Context, prof config.AWSProfile) (*provider.Credential, error) {
	env := p.awsCLIEnv()

	// If role_arn is configured, assume that role (supporting optional inline/file session policy).
	if prof.RoleARN != "" {
		return p.fetchAWSCLIAssumeRole(ctx, prof, env)
	}

	args := []string{
		"configure", "export-credentials",
		"--profile", prof.Credential,
		"--format", "process",
	}
	stdout, stderr, err := runCmdEnv(ctx, env, p.cfg.AWSBin, args...)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%w: aws export-credentials %s: %s", provider.ErrUpstream, prof.Credential, msg)
	}
	return parseCredentialProcessJSON(stdout)
}

func (p *Provider) fetchAWSCLIAssumeRole(ctx context.Context, prof config.AWSProfile, env []string) (*provider.Credential, error) {
	args := []string{
		"sts", "assume-role",
		"--profile", prof.Credential,
		"--role-arn", prof.RoleARN,
		"--role-session-name", "garm-agent",
		"--output", "json",
	}
	if prof.Region != "" {
		args = append(args, "--region", prof.Region)
	}
	if prof.SessionPolicyFile != "" {
		policyBytes, err := os.ReadFile(prof.SessionPolicyFile)
		if err != nil {
			return nil, fmt.Errorf("%w: read session_policy_file %s: %v", provider.ErrUpstream, prof.SessionPolicyFile, err)
		}
		args = append(args, "--policy", string(bytes.TrimSpace(policyBytes)))
	} else if prof.SessionPolicy != "" {
		args = append(args, "--policy", prof.SessionPolicy)
	}

	stdout, stderr, err := runCmdEnv(ctx, env, p.cfg.AWSBin, args...)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%w: aws sts assume-role %s: %s", provider.ErrUpstream, prof.RoleARN, msg)
	}

	var stsResp struct {
		Credentials struct {
			AccessKeyID     string `json:"AccessKeyId"`
			SecretAccessKey string `json:"SecretAccessKey"`
			SessionToken    string `json:"SessionToken"`
			Expiration      string `json:"Expiration"`
		} `json:"Credentials"`
	}
	if err := json.Unmarshal(stdout, &stsResp); err != nil {
		return nil, fmt.Errorf("%w: decode sts assume-role JSON: %v", provider.ErrUpstream, err)
	}
	if stsResp.Credentials.AccessKeyID == "" || stsResp.Credentials.SecretAccessKey == "" {
		return nil, fmt.Errorf("%w: sts assume-role JSON missing credentials", provider.ErrUpstream)
	}
	var exp time.Time
	if stsResp.Credentials.Expiration != "" {
		parsed, err := parseTimestamp(stsResp.Credentials.Expiration)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid sts Expiration %q: %v", provider.ErrUpstream, stsResp.Credentials.Expiration, err)
		}
		exp = parsed
	}
	return &provider.Credential{
		Version:         1,
		AccessKeyID:     stsResp.Credentials.AccessKeyID,
		SecretAccessKey: stsResp.Credentials.SecretAccessKey,
		SessionToken:    stsResp.Credentials.SessionToken,
		Expiration:      exp,
	}, nil
}

func (p *Provider) awsCLIEnv() []string {
	if p.cfg.AWSConfigFile == "" && p.cfg.AWSSharedCredentialsFile == "" {
		return nil
	}
	base := os.Environ()
	out := make([]string, 0, len(base)+2)
	for _, kv := range base {
		key, _, _ := strings.Cut(kv, "=")
		if p.cfg.AWSConfigFile != "" && key == "AWS_CONFIG_FILE" {
			continue
		}
		if p.cfg.AWSSharedCredentialsFile != "" && key == "AWS_SHARED_CREDENTIALS_FILE" {
			continue
		}
		out = append(out, kv)
	}
	if p.cfg.AWSConfigFile != "" {
		out = append(out, "AWS_CONFIG_FILE="+p.cfg.AWSConfigFile)
	}
	if p.cfg.AWSSharedCredentialsFile != "" {
		out = append(out, "AWS_SHARED_CREDENTIALS_FILE="+p.cfg.AWSSharedCredentialsFile)
	}
	return out
}

func parseCredentialProcessJSON(data []byte) (*provider.Credential, error) {
	var raw struct {
		Version         int    `json:"Version"`
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		SessionToken    string `json:"SessionToken"`
		Expiration      string `json:"Expiration"`
		// Also accept lowercase snake_case raw JSON if a backend omits credential-process casing.
		AccessKeyIDLower     string `json:"access_key_id"`
		SecretAccessKeyLower string `json:"secret_access_key"`
		SessionTokenLower    string `json:"session_token"`
		ExpirationLower      string `json:"expiration"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%w: decode credential JSON: %v", provider.ErrUpstream, err)
	}

	akid := firstNonEmpty(raw.AccessKeyID, raw.AccessKeyIDLower)
	secret := firstNonEmpty(raw.SecretAccessKey, raw.SecretAccessKeyLower)
	token := firstNonEmpty(raw.SessionToken, raw.SessionTokenLower)
	expStr := firstNonEmpty(raw.Expiration, raw.ExpirationLower)

	if akid == "" || secret == "" {
		return nil, fmt.Errorf("%w: credential JSON missing AccessKeyId or SecretAccessKey", provider.ErrUpstream)
	}

	var exp time.Time
	if expStr != "" {
		parsed, err := parseTimestamp(expStr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid Expiration %q: %v", provider.ErrUpstream, expStr, err)
		}
		exp = parsed
	}

	version := raw.Version
	if version == 0 {
		version = 1
	}

	return &provider.Credential{
		Version:         version,
		AccessKeyID:     akid,
		SecretAccessKey: secret,
		SessionToken:    token,
		Expiration:      exp,
	}, nil
}

// ListStatus queries `creds list --format json` or inspects `~/.aws` SSO cache & profiles.
func (p *Provider) ListStatus(ctx context.Context) ([]provider.StatusItem, error) {
	if p.cfg.Backend == "aws-cli" {
		return p.listAWSCLIStatus(ctx), nil
	}

	args := []string{"list", "--format", "json", "-q"}
	if p.cfg.CredsSocket != "" {
		args = append(args, "--socket", p.cfg.CredsSocket)
	}

	execCtx, cancel := context.WithTimeout(ctx, defaultExecTimeout)
	defer cancel()

	stdout, stderr, err := runCmd(execCtx, p.cfg.CredsBin, args...)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return []provider.StatusItem{{
			Provider: "aws",
			Name:     "credsd",
			Kind:     "daemon",
			State:    "unreachable",
			Message:  msg,
		}}, nil
	}

	return parseCredsListJSON(stdout, p.now())
}

func parseCredsListJSON(data []byte, now time.Time) ([]provider.StatusItem, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}

	var rawItems []map[string]any
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rawItems); err != nil {
			return nil, fmt.Errorf("%w: parse creds list json: %v", provider.ErrUpstream, err)
		}
	} else {
		var wrapper map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &wrapper); err != nil {
			return nil, fmt.Errorf("%w: parse creds list json object: %v", provider.ErrUpstream, err)
		}
		for _, key := range []string{"credentials", "items", "entries"} {
			if raw, ok := wrapper[key]; ok {
				if err := json.Unmarshal(raw, &rawItems); err == nil {
					break
				}
			}
		}
	}

	items := make([]provider.StatusItem, 0, len(rawItems))
	for _, m := range rawItems {
		item := provider.StatusItem{
			Provider: "aws",
			Name:     strField(m, "name", "credential", "id"),
			Kind:     strField(m, "kind", "type", "provider"),
			State:    strField(m, "state", "status"),
			Message:  strField(m, "message", "error", "detail"),
		}
		if expStr := strField(m, "expires_at", "expiration", "session_expires_at", "sso_expires_at"); expStr != "" {
			if t, err := parseTimestamp(expStr); err == nil {
				item.ExpiresAt = t
			}
		}
		if needsLogin, ok := boolField(m, "needs_login", "login_required"); ok && needsLogin {
			item.State = "needs_login"
			if item.Message == "" {
				item.Message = "needs creds login"
			}
		}
		if item.State == "" {
			switch {
			case !item.ExpiresAt.IsZero() && !item.ExpiresAt.After(now):
				item.State = "expired"
				if item.Message == "" {
					item.Message = "needs creds login"
				}
			case !item.ExpiresAt.IsZero():
				item.State = "valid"
			default:
				item.State = "ok"
			}
		}
		items = append(items, item)
	}
	return items, nil
}

func (p *Provider) listAWSCLIStatus(ctx context.Context) []provider.StatusItem {
	now := p.now()
	var items []provider.StatusItem

	// 1. Inspect ~/.aws/sso/cache/*.json for active/expired AWS SSO access tokens.
	ssoDir := p.cfg.AWSSSOCacheDir
	if ssoDir == "" {
		ssoDir = config.ExpandPath("~/.aws/sso/cache")
	}
	if entries, err := os.ReadDir(ssoDir); err == nil {
		// Group by startUrl keeping the newest expiration.
		type ssoEntry struct {
			name      string
			expiresAt time.Time
		}
		latest := map[string]ssoEntry{}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(ssoDir, ent.Name()))
			if err != nil {
				continue
			}
			var tok struct {
				StartURL    string `json:"startUrl"`
				AccessToken string `json:"accessToken"`
				ExpiresAt   string `json:"expiresAt"`
				Region      string `json:"region"`
			}
			if err := json.Unmarshal(raw, &tok); err != nil || tok.StartURL == "" || tok.AccessToken == "" {
				continue
			}
			exp, err := parseTimestamp(tok.ExpiresAt)
			if err != nil {
				continue
			}
			if prev, ok := latest[tok.StartURL]; !ok || exp.After(prev.expiresAt) {
				latest[tok.StartURL] = ssoEntry{name: tok.StartURL, expiresAt: exp}
			}
		}

		urls := make([]string, 0, len(latest))
		for u := range latest {
			urls = append(urls, u)
		}
		sort.Strings(urls)
		for _, u := range urls {
			e := latest[u]
			state := "valid"
			msg := ""
			if !e.expiresAt.After(now) {
				state = "needs_login"
				msg = "needs aws sso login"
			}
			items = append(items, provider.StatusItem{
				Provider:  "aws",
				Name:      e.name,
				Kind:      "aws-sso",
				State:     state,
				ExpiresAt: e.expiresAt,
				Message:   msg,
			})
		}
	}

	// 2. Verify aws CLI can list ~/.aws profiles and check configured profiles exist.
	execCtx, cancel := context.WithTimeout(ctx, defaultExecTimeout)
	defer cancel()
	stdout, stderr, err := runCmdEnv(execCtx, p.awsCLIEnv(), p.cfg.AWSBin, "configure", "list-profiles")
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		items = append(items, provider.StatusItem{
			Provider: "aws",
			Name:     "aws-cli",
			Kind:     "aws-cli",
			State:    "unreachable",
			Message:  msg,
		})
		return items
	}

	available := map[string]bool{}
	for _, line := range strings.Split(string(stdout), "\n") {
		if name := strings.TrimSpace(line); name != "" {
			available[name] = true
		}
	}

	var missing []string
	for name, prof := range p.cfg.Profiles {
		if p.cfg.EffectiveBackend(prof) != "aws-cli" {
			continue
		}
		if !available[prof.Credential] {
			missing = append(missing, fmt.Sprintf("%s->%s", name, prof.Credential))
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		items = append(items, provider.StatusItem{
			Provider: "aws",
			Name:     "aws-cli",
			Kind:     "aws-cli",
			State:    "error",
			Message:  "missing ~/.aws profile(s): " + strings.Join(missing, ", "),
		})
	} else {
		items = append(items, provider.StatusItem{
			Provider: "aws",
			Name:     "aws-cli",
			Kind:     "aws-cli",
			State:    "valid",
			Message:  fmt.Sprintf("%d profile(s) configured (%d in ~/.aws)", len(p.cfg.Profiles), len(available)),
		})
	}
	return items
}

func runCmd(ctx context.Context, bin string, args ...string) ([]byte, string, error) {
	return runCmdEnv(ctx, nil, bin, args...)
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

func parseTimestamp(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported time format %q", s)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func boolField(m map[string]any, keys ...string) (bool, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if b, ok := v.(bool); ok {
				return b, true
			}
		}
	}
	return false, false
}

func cloneCred(c *provider.Credential) *provider.Credential {
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}
