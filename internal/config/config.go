package config

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Policy defines the authorization mode for a profile or default fallback.
type Policy string

const (
	PolicyDeny  Policy = "deny"
	PolicyAsk   Policy = "ask"
	PolicyAllow Policy = "allow"
)

// Valid reports whether p is a recognized policy value.
func (p Policy) Valid() bool {
	switch p {
	case PolicyDeny, PolicyAsk, PolicyAllow:
		return true
	default:
		return false
	}
}

// Duration wraps time.Duration with YAML string marshaling/unmarshaling.
type Duration struct {
	time.Duration
}

// UnmarshalYAML parses a Go duration string such as "45s", "30m", or "2h".
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		d.Duration = 0
		return nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	if parsed < 0 {
		return fmt.Errorf("duration %q must not be negative", raw)
	}
	d.Duration = parsed
	return nil
}

// MarshalYAML encodes a duration as a Go duration string.
func (d Duration) MarshalYAML() (any, error) {
	if d.Duration == 0 {
		return "", nil
	}
	return d.Duration.String(), nil
}

// Config is the root configuration for garm.
type Config struct {
	AgentSocket   string              `yaml:"agent_socket"`
	AgentHTTP     string              `yaml:"agent_http"`
	AdminSocket   string              `yaml:"admin_socket"`
	StateFile     string              `yaml:"state_file"`
	AuditFile     string              `yaml:"audit_file"`
	DefaultPolicy Policy              `yaml:"default_policy"`
	AskTimeout    Duration            `yaml:"ask_timeout"`
	Notifications NotificationsConfig `yaml:"notifications"`
	AWS           AWSConfig           `yaml:"aws"`
	GCP           GCPConfig           `yaml:"gcp"`
	Azure         AzureConfig         `yaml:"azure"`
	Rules         []PathRule          `yaml:"rules"`
}

// NotificationsConfig controls desktop / custom notifications when a JIT ask or login expiry occurs.
type NotificationsConfig struct {
	Enabled *bool  `yaml:"enabled,omitempty"`
	Mode    string `yaml:"mode,omitempty"` // "banner" (default) | "dialog" (interactive macOS dialog)
	Sound   string `yaml:"sound,omitempty"`
	Command string `yaml:"command,omitempty"`
}

// EffectiveMode returns the notification mode ("banner" or "dialog").
func (n NotificationsConfig) EffectiveMode() string {
	if n.Mode == "" {
		return "banner"
	}
	return n.Mode
}

// IsEnabled reports whether notifications are enabled (defaults to true when omitted).
func (n NotificationsConfig) IsEnabled() bool {
	if n.Enabled == nil {
		return true
	}
	return *n.Enabled
}

// AWSConfig configures the AWS credential provider.
type AWSConfig struct {
	Backend                    string                `yaml:"backend,omitempty"`
	CredsBin                   string                `yaml:"creds_bin,omitempty"`
	CredsSocket                string                `yaml:"creds_socket,omitempty"`
	AWSBin                     string                `yaml:"aws_bin,omitempty"`
	AWSConfigFile              string                `yaml:"aws_config_file,omitempty"`
	AWSSharedCredentialsFile   string                `yaml:"aws_shared_credentials_file,omitempty"`
	AWSSSOCacheDir             string                `yaml:"aws_sso_cache_dir,omitempty"`
	DenyCredentials            []string              `yaml:"deny_credentials,omitempty"`
	Profiles                   map[string]AWSProfile `yaml:"profiles,omitempty"`
}

// AWSProfile maps a virtual agent-facing profile name to credsd / aws-cli parameters.
type AWSProfile struct {
	Credential        string   `yaml:"credential,omitempty"`
	AWSProfile        string   `yaml:"aws_profile,omitempty"`
	Account           string   `yaml:"account,omitempty"`
	Role              string   `yaml:"role,omitempty"`
	RoleARN           string   `yaml:"role_arn,omitempty"`
	Region            string   `yaml:"region,omitempty"`
	Policy            Policy   `yaml:"policy,omitempty"`
	MaxTTL            Duration `yaml:"max_ttl,omitempty"`
	SessionPolicy     string   `yaml:"session_policy,omitempty"`
	SessionPolicyFile string   `yaml:"session_policy_file,omitempty"`
	Backend           string   `yaml:"backend,omitempty"`
}

// GCPConfig configures the Google Cloud credential provider (via host `gcloud`).
type GCPConfig struct {
	GCloudBin           string                `yaml:"gcloud_bin,omitempty"`
	GCloudConfigDir     string                `yaml:"gcloud_config_dir,omitempty"`
	DenyProjects        []string              `yaml:"deny_projects,omitempty"`
	DenyServiceAccounts []string              `yaml:"deny_service_accounts,omitempty"`
	Profiles            map[string]GCPProfile `yaml:"profiles,omitempty"`
}

// GCPProfile maps a virtual agent-facing GCP profile to `gcloud auth print-access-token` parameters.
type GCPProfile struct {
	Project                   string   `yaml:"project,omitempty"`
	Account                   string   `yaml:"account,omitempty"`
	ImpersonateServiceAccount string   `yaml:"impersonate_service_account,omitempty"`
	Scopes                    []string `yaml:"scopes,omitempty"`
	Lifetime                  Duration `yaml:"lifetime,omitempty"`
	Policy                    Policy   `yaml:"policy,omitempty"`
	MaxTTL                    Duration `yaml:"max_ttl,omitempty"`
}

// AzureConfig configures the Azure credential provider (via host `az` CLI).
type AzureConfig struct {
	AZBin             string                  `yaml:"az_bin,omitempty"`
	AzureConfigDir    string                  `yaml:"azure_config_dir,omitempty"`
	DenySubscriptions []string                `yaml:"deny_subscriptions,omitempty"`
	DenyTenants       []string                `yaml:"deny_tenants,omitempty"`
	Profiles          map[string]AzureProfile `yaml:"profiles,omitempty"`
}

// AzureProfile maps a virtual agent-facing Azure profile to `az account get-access-token` parameters.
type AzureProfile struct {
	Subscription     string   `yaml:"subscription,omitempty"`
	Tenant           string   `yaml:"tenant,omitempty"`
	Resource         string   `yaml:"resource,omitempty"`
	AllowedResources []string `yaml:"allowed_resources,omitempty"`
	Policy           Policy   `yaml:"policy,omitempty"`
	MaxTTL           Duration `yaml:"max_ttl,omitempty"`
}

// PathRule applies automatic defaults/grants based on the agent's working directory.
type PathRule struct {
	Match string       `yaml:"match"`
	AWS   ProviderRule `yaml:"aws"`
	GCP   ProviderRule `yaml:"gcp"`
	Azure ProviderRule `yaml:"azure"`
}

// ProviderRule specifies profile rules for a matched working directory.
type ProviderRule struct {
	DefaultProfile string   `yaml:"default_profile,omitempty"`
	Allow          []string `yaml:"allow,omitempty"`
	Ask            []string `yaml:"ask,omitempty"`
	Deny           []string `yaml:"deny,omitempty"`
}

// MatchedRules holds merged per-provider path rules for a working directory.
type MatchedRules struct {
	AWS   ProviderRule
	GCP   ProviderRule
	Azure ProviderRule
}

// DefaultPath returns the default configuration file path (~/.config/garm/config.yaml).
func DefaultPath() string {
	if env := os.Getenv("GARM_CONFIG"); env != "" {
		return ExpandPath(env)
	}
	return ExpandPath("~/.config/garm/config.yaml")
}

// DefaultConfig returns a Config populated with safe defaults.
func DefaultConfig() *Config {
	enabled := true
	return &Config{
		AgentSocket:   ExpandPath("~/.local/state/garm/agent.sock"),
		AgentHTTP:     "127.0.0.1:17492",
		AdminSocket:   ExpandPath("~/.local/state/garm/admin.sock"),
		StateFile:     ExpandPath("~/.local/state/garm/state.json"),
		AuditFile:     ExpandPath("~/.local/state/garm/audit.jsonl"),
		DefaultPolicy: PolicyDeny,
		AskTimeout:    Duration{Duration: 45 * time.Second},
		Notifications: NotificationsConfig{
			Enabled: &enabled,
			Mode:    "banner",
			Sound:   "Glass",
		},
		AWS: AWSConfig{
			Backend:  "credsd",
			CredsBin: "creds",
			AWSBin:   "aws",
			Profiles: map[string]AWSProfile{},
		},
		GCP: GCPConfig{
			GCloudBin: "gcloud",
			Profiles:  map[string]GCPProfile{},
		},
		Azure: AzureConfig{
			AZBin:    "az",
			Profiles: map[string]AzureProfile{},
		},
	}
}

// Load reads and parses a YAML configuration file from p.
func Load(p string) (*Config, error) {
	if p == "" {
		p = DefaultPath()
	}
	p = ExpandPath(p)

	data, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", p, err)
	}
	return Parse(data)
}

// LoadOrDefault loads the configuration file if it exists, otherwise returns DefaultConfig.
func LoadOrDefault(p string) (*Config, error) {
	if p == "" {
		p = DefaultPath()
	}
	p = ExpandPath(p)
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return DefaultConfig(), nil
	}
	return Load(p)
}

// Parse decodes YAML bytes into a validated Config with defaults applied.
func Parse(data []byte) (*Config, error) {
	cfg := DefaultConfig()

	// Detect explicitly empty agent_http so users can disable TCP with agent_http: "".
	var rawMap map[string]any
	if err := yaml.Unmarshal(data, &rawMap); err != nil {
		return nil, fmt.Errorf("parse config yaml: %w", err)
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("decode config yaml: %w", err)
	}

	if _, ok := rawMap["agent_http"]; !ok {
		cfg.AgentHTTP = "127.0.0.1:17492"
	}
	if _, ok := rawMap["state_file"]; !ok {
		cfg.StateFile = "~/.local/state/garm/state.json"
	}
	if _, ok := rawMap["audit_file"]; !ok {
		cfg.AuditFile = "~/.local/state/garm/audit.jsonl"
	}
	// Preserve explicitly empty notifications.sound (for silent notifications).
	if rawNotif, ok := rawMap["notifications"].(map[string]any); ok {
		if _, hasSound := rawNotif["sound"]; !hasSound {
			cfg.Notifications.Sound = "Glass"
		}
	}

	cfg.applyDefaultsAndExpand()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) applyDefaultsAndExpand() {
	if c.AgentSocket == "" {
		c.AgentSocket = "~/.local/state/garm/agent.sock"
	}
	if c.AdminSocket == "" {
		c.AdminSocket = "~/.local/state/garm/admin.sock"
	}
	if c.DefaultPolicy == "" {
		c.DefaultPolicy = PolicyDeny
	}
	if c.AskTimeout.Duration == 0 {
		c.AskTimeout.Duration = 45 * time.Second
	}

	c.AgentSocket = ExpandPath(c.AgentSocket)
	c.AdminSocket = ExpandPath(c.AdminSocket)
	if c.StateFile != "" {
		c.StateFile = ExpandPath(c.StateFile)
	}
	if c.AuditFile != "" {
		c.AuditFile = ExpandPath(c.AuditFile)
	}
	if c.Notifications.Mode == "" {
		c.Notifications.Mode = "banner"
	}

	if c.AWS.Backend == "" {
		c.AWS.Backend = "credsd"
	}
	if c.AWS.CredsBin == "" {
		c.AWS.CredsBin = "creds"
	}
	if c.AWS.AWSBin == "" {
		c.AWS.AWSBin = "aws"
	}
	if c.AWS.CredsSocket != "" {
		c.AWS.CredsSocket = ExpandPath(c.AWS.CredsSocket)
	}
	if c.AWS.AWSConfigFile != "" {
		c.AWS.AWSConfigFile = ExpandPath(c.AWS.AWSConfigFile)
	}
	if c.AWS.AWSSharedCredentialsFile != "" {
		c.AWS.AWSSharedCredentialsFile = ExpandPath(c.AWS.AWSSharedCredentialsFile)
	}
	if c.AWS.AWSSSOCacheDir != "" {
		c.AWS.AWSSSOCacheDir = ExpandPath(c.AWS.AWSSSOCacheDir)
	}
	if c.AWS.Profiles == nil {
		c.AWS.Profiles = map[string]AWSProfile{}
	}
	for name, prof := range c.AWS.Profiles {
		if prof.Credential == "" && prof.AWSProfile != "" {
			prof.Credential = prof.AWSProfile
		}
		if prof.SessionPolicyFile != "" {
			prof.SessionPolicyFile = ExpandPath(prof.SessionPolicyFile)
		}
		if prof.Backend == "" {
			prof.Backend = c.AWS.Backend
		}
		c.AWS.Profiles[name] = prof
	}
	if c.GCP.GCloudBin == "" {
		c.GCP.GCloudBin = "gcloud"
	}
	if c.GCP.GCloudConfigDir != "" {
		c.GCP.GCloudConfigDir = ExpandPath(c.GCP.GCloudConfigDir)
	}
	if c.GCP.Profiles == nil {
		c.GCP.Profiles = map[string]GCPProfile{}
	}
	if c.Azure.AZBin == "" {
		c.Azure.AZBin = "az"
	}
	if c.Azure.AzureConfigDir != "" {
		c.Azure.AzureConfigDir = ExpandPath(c.Azure.AzureConfigDir)
	}
	if c.Azure.Profiles == nil {
		c.Azure.Profiles = map[string]AzureProfile{}
	}
	for i := range c.Rules {
		c.Rules[i].Match = ExpandPath(c.Rules[i].Match)
	}
}

// Validate checks structural validity of the configuration.
func (c *Config) Validate() error {
	if !c.DefaultPolicy.Valid() {
		return fmt.Errorf("invalid default_policy %q (must be deny, ask, or allow)", c.DefaultPolicy)
	}
	if c.AdminSocket == "" {
		return errors.New("admin_socket must not be empty")
	}
	if c.AgentSocket == "" && c.AgentHTTP == "" {
		return errors.New("at least one of agent_socket or agent_http must be configured")
	}
	if c.AWS.Backend != "credsd" && c.AWS.Backend != "aws-cli" {
		return fmt.Errorf("invalid aws.backend %q (must be credsd or aws-cli)", c.AWS.Backend)
	}
	if m := c.Notifications.EffectiveMode(); m != "banner" && m != "dialog" {
		return fmt.Errorf("invalid notifications.mode %q (must be banner or dialog)", m)
	}
	for _, pat := range c.AWS.DenyCredentials {
		if _, err := path.Match(pat, "test"); err != nil {
			return fmt.Errorf("invalid aws.deny_credentials pattern %q: %w", pat, err)
		}
	}
	for name, prof := range c.AWS.Profiles {
		if strings.TrimSpace(name) == "" {
			return errors.New("aws profile name must not be empty")
		}
		if strings.TrimSpace(prof.Credential) == "" {
			return fmt.Errorf("aws.profiles.%s: credential (or aws_profile) must not be empty", name)
		}
		if (prof.Account != "") != (prof.Role != "") {
			return fmt.Errorf("aws.profiles.%s: account and role must either both be set or both be empty", name)
		}
		if prof.Policy != "" && !prof.Policy.Valid() {
			return fmt.Errorf("aws.profiles.%s: invalid policy %q", name, prof.Policy)
		}
		if prof.Backend != "" && prof.Backend != "credsd" && prof.Backend != "aws-cli" {
			return fmt.Errorf("aws.profiles.%s: invalid backend %q", name, prof.Backend)
		}
		if prof.SessionPolicy != "" && prof.SessionPolicyFile != "" {
			return fmt.Errorf("aws.profiles.%s: set either session_policy or session_policy_file, not both", name)
		}
	}
	for _, pat := range c.GCP.DenyProjects {
		if _, err := path.Match(pat, "test"); err != nil {
			return fmt.Errorf("invalid gcp.deny_projects pattern %q: %w", pat, err)
		}
	}
	for _, pat := range c.GCP.DenyServiceAccounts {
		if _, err := path.Match(pat, "test"); err != nil {
			return fmt.Errorf("invalid gcp.deny_service_accounts pattern %q: %w", pat, err)
		}
	}
	for name, prof := range c.GCP.Profiles {
		if strings.TrimSpace(name) == "" {
			return errors.New("gcp profile name must not be empty")
		}
		if strings.TrimSpace(prof.Project) == "" && strings.TrimSpace(prof.ImpersonateServiceAccount) == "" && strings.TrimSpace(prof.Account) == "" {
			return fmt.Errorf("gcp.profiles.%s: at least one of project, account, or impersonate_service_account must be set", name)
		}
		if prof.Policy != "" && !prof.Policy.Valid() {
			return fmt.Errorf("gcp.profiles.%s: invalid policy %q", name, prof.Policy)
		}
	}
	for _, pat := range c.Azure.DenySubscriptions {
		if _, err := path.Match(pat, "test"); err != nil {
			return fmt.Errorf("invalid azure.deny_subscriptions pattern %q: %w", pat, err)
		}
	}
	for _, pat := range c.Azure.DenyTenants {
		if _, err := path.Match(pat, "test"); err != nil {
			return fmt.Errorf("invalid azure.deny_tenants pattern %q: %w", pat, err)
		}
	}
	for name, prof := range c.Azure.Profiles {
		if strings.TrimSpace(name) == "" {
			return errors.New("azure profile name must not be empty")
		}
		if prof.Policy != "" && !prof.Policy.Valid() {
			return fmt.Errorf("azure.profiles.%s: invalid policy %q", name, prof.Policy)
		}
		for _, pat := range prof.AllowedResources {
			if _, err := path.Match(pat, "test"); err != nil {
				return fmt.Errorf("azure.profiles.%s: invalid allowed_resources pattern %q: %w", name, pat, err)
			}
		}
	}
	return nil
}

// Warnings returns non-fatal configuration advisories (such as profiles referencing denied credentials).
func (c *Config) Warnings() []string {
	var warnings []string
	for name, prof := range c.AWS.Profiles {
		if matched, pat := c.AWS.MatchDeniedCredential(prof.Credential); matched {
			warnings = append(warnings, fmt.Sprintf(
				"aws.profiles.%s references credential %q which is blocked by aws.deny_credentials pattern %q",
				name, prof.Credential, pat,
			))
		}
	}
	for name, prof := range c.GCP.Profiles {
		if matched, pat := c.GCP.MatchDeniedProject(prof.Project); matched {
			warnings = append(warnings, fmt.Sprintf(
				"gcp.profiles.%s references project %q which is blocked by gcp.deny_projects pattern %q",
				name, prof.Project, pat,
			))
		}
		if matched, pat := c.GCP.MatchDeniedServiceAccount(prof.ImpersonateServiceAccount); matched {
			warnings = append(warnings, fmt.Sprintf(
				"gcp.profiles.%s references service account %q which is blocked by gcp.deny_service_accounts pattern %q",
				name, prof.ImpersonateServiceAccount, pat,
			))
		}
	}
	for name, prof := range c.Azure.Profiles {
		if matched, pat := c.Azure.MatchDeniedSubscription(prof.Subscription); matched {
			warnings = append(warnings, fmt.Sprintf(
				"azure.profiles.%s references subscription %q which is blocked by azure.deny_subscriptions pattern %q",
				name, prof.Subscription, pat,
			))
		}
		if matched, pat := c.Azure.MatchDeniedTenant(prof.Tenant); matched {
			warnings = append(warnings, fmt.Sprintf(
				"azure.profiles.%s references tenant %q which is blocked by azure.deny_tenants pattern %q",
				name, prof.Tenant, pat,
			))
		}
	}
	return warnings
}

// IsCredentialDenied reports whether credName matches any pattern in deny_credentials.
func (a AWSConfig) IsCredentialDenied(credName string) bool {
	matched, _ := a.MatchDeniedCredential(credName)
	return matched
}

// MatchDeniedCredential returns true and the matching pattern if credName is denied.
func (a AWSConfig) MatchDeniedCredential(credName string) (bool, string) {
	for _, pat := range a.DenyCredentials {
		ok, err := path.Match(pat, credName)
		if err == nil && ok {
			return true, pat
		}
	}
	return false, ""
}

// EffectiveBackend returns the backend configured for a profile, falling back to AWSConfig.Backend.
func (a AWSConfig) EffectiveBackend(prof AWSProfile) string {
	if prof.Backend != "" {
		return prof.Backend
	}
	if a.Backend != "" {
		return a.Backend
	}
	return "credsd"
}

// MatchDeniedProject reports whether project matches any pattern in gcp.deny_projects.
func (g GCPConfig) MatchDeniedProject(project string) (bool, string) {
	if project == "" {
		return false, ""
	}
	for _, pat := range g.DenyProjects {
		ok, err := path.Match(pat, project)
		if err == nil && ok {
			return true, pat
		}
	}
	return false, ""
}

// MatchDeniedServiceAccount reports whether sa matches any pattern in gcp.deny_service_accounts.
func (g GCPConfig) MatchDeniedServiceAccount(sa string) (bool, string) {
	if sa == "" {
		return false, ""
	}
	for _, pat := range g.DenyServiceAccounts {
		ok, err := path.Match(pat, sa)
		if err == nil && ok {
			return true, pat
		}
	}
	return false, ""
}

// IsProfileDenied reports whether prof violates either deny_projects or deny_service_accounts.
func (g GCPConfig) IsProfileDenied(prof GCPProfile) (bool, string) {
	if ok, pat := g.MatchDeniedProject(prof.Project); ok {
		return true, fmt.Sprintf("project %q matches deny_projects pattern %q", prof.Project, pat)
	}
	if ok, pat := g.MatchDeniedServiceAccount(prof.ImpersonateServiceAccount); ok {
		return true, fmt.Sprintf("service account %q matches deny_service_accounts pattern %q", prof.ImpersonateServiceAccount, pat)
	}
	return false, ""
}

// MatchDeniedSubscription reports whether sub matches any pattern in azure.deny_subscriptions.
func (a AzureConfig) MatchDeniedSubscription(sub string) (bool, string) {
	if sub == "" {
		return false, ""
	}
	for _, pat := range a.DenySubscriptions {
		ok, err := path.Match(pat, sub)
		if err == nil && ok {
			return true, pat
		}
	}
	return false, ""
}

// MatchDeniedTenant reports whether tenant matches any pattern in azure.deny_tenants.
func (a AzureConfig) MatchDeniedTenant(tenant string) (bool, string) {
	if tenant == "" {
		return false, ""
	}
	for _, pat := range a.DenyTenants {
		ok, err := path.Match(pat, tenant)
		if err == nil && ok {
			return true, pat
		}
	}
	return false, ""
}

// IsProfileDenied reports whether prof violates either deny_subscriptions or deny_tenants.
func (a AzureConfig) IsProfileDenied(prof AzureProfile) (bool, string) {
	if ok, pat := a.MatchDeniedSubscription(prof.Subscription); ok {
		return true, fmt.Sprintf("subscription %q matches deny_subscriptions pattern %q", prof.Subscription, pat)
	}
	if ok, pat := a.MatchDeniedTenant(prof.Tenant); ok {
		return true, fmt.Sprintf("tenant %q matches deny_tenants pattern %q", prof.Tenant, pat)
	}
	return false, ""
}

// IsResourceAllowed reports whether the requested Azure resource audience is permitted by prof.AllowedResources.
// When AllowedResources is empty, all resources are allowed.
func (p AzureProfile) IsResourceAllowed(resource string) bool {
	if len(p.AllowedResources) == 0 {
		return true
	}
	norm := strings.TrimRight(strings.ToLower(strings.TrimSpace(resource)), "/")
	for _, pat := range p.AllowedResources {
		normPat := strings.TrimRight(strings.ToLower(strings.TrimSpace(pat)), "/")
		if ok, err := path.Match(normPat, norm); err == nil && ok {
			return true
		}
	}
	return false
}

// MatchRules merges all path rules matching workDir in order (legacy AWS-only helper).
func (c *Config) MatchRules(workDir string) ProviderRule {
	return c.MatchAllRules(workDir).AWS
}

// MatchAllRules merges all provider path rules matching workDir in order.
func (c *Config) MatchAllRules(workDir string) MatchedRules {
	var merged MatchedRules
	if workDir == "" {
		return merged
	}
	cleanDir := filepath.Clean(ExpandPath(workDir))
	for _, rule := range c.Rules {
		if matchWorkDir(rule.Match, cleanDir) {
			mergeProviderRule(&merged.AWS, rule.AWS)
			mergeProviderRule(&merged.GCP, rule.GCP)
			mergeProviderRule(&merged.Azure, rule.Azure)
		}
	}
	return merged
}

func mergeProviderRule(dst *ProviderRule, src ProviderRule) {
	if src.DefaultProfile != "" {
		dst.DefaultProfile = src.DefaultProfile
	}
	dst.Allow = appendUnique(dst.Allow, src.Allow...)
	dst.Ask = appendUnique(dst.Ask, src.Ask...)
	dst.Deny = appendUnique(dst.Deny, src.Deny...)
}

func matchWorkDir(pattern, dir string) bool {
	if pattern == "" {
		return false
	}
	pat := filepath.Clean(ExpandPath(pattern))

	// Support trailing /** (matches prefix directory and any descendant).
	if strings.HasSuffix(pat, string(filepath.Separator)+"**") {
		base := strings.TrimSuffix(pat, string(filepath.Separator)+"**")
		if dir == base || strings.HasPrefix(dir, base+string(filepath.Separator)) {
			return true
		}
	}

	// Support trailing /* (matches immediate child or deeper subdirectory when used as a repo root rule).
	if strings.HasSuffix(pat, string(filepath.Separator)+"*") {
		base := strings.TrimSuffix(pat, string(filepath.Separator)+"*")
		if strings.HasPrefix(dir, base+string(filepath.Separator)) {
			return true
		}
	}

	if ok, err := filepath.Match(pat, dir); err == nil && ok {
		return true
	}
	return pat == dir
}

func appendUnique(dst []string, items ...string) []string {
	seen := make(map[string]struct{}, len(dst))
	for _, s := range dst {
		seen[s] = struct{}{}
	}
	for _, item := range items {
		if _, ok := seen[item]; !ok {
			seen[item] = struct{}{}
			dst = append(dst, item)
		}
	}
	return dst
}

// ExpandPath expands a leading "~/" to the current user's home directory.
func ExpandPath(p string) string {
	if p == "" {
		return ""
	}
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// SampleYAML returns a starter configuration file suitable for `garm init`.
func SampleYAML() string {
	return `agent_socket: "~/.local/state/garm/agent.sock"
agent_http: "127.0.0.1:17492" # set to "" to disable TCP listener
admin_socket: "~/.local/state/garm/admin.sock"

default_policy: "deny" # deny | ask | allow
ask_timeout: "45s"

aws:
  backend: "credsd" # "credsd" or "aws-cli" (uses classic ~/.aws/config & ~/.aws/credentials)

  # Global hard guard — garm will never fetch credentials matching these patterns.
  deny_credentials:
    - "*-admin"
    - "*-write"

  # Virtual profiles exposed to agents via generated AWS_CONFIG_FILE.
  profiles:
    dev:
      credential: "dev-agent"
      region: "eu-west-1"
      max_ttl: "2h"
    prod:
      credential: "prod-ro"
      region: "eu-west-1"
      policy: "ask" # always require JIT approval
      max_ttl: "30m"

# Optional working-directory rules applied automatically by ` + "`garm run`" + `.
rules:
  - match: "~/Src/*"
    aws:
      default_profile: "dev"
      allow: ["dev"]
      ask: ["prod"]
`
}

// SampleAWSCLIYAML returns a starter configuration using classic ~/.aws profiles via AWS CLI.
func SampleAWSCLIYAML() string {
	return `agent_socket: "~/.local/state/garm/agent.sock"
agent_http: "127.0.0.1:17492" # set to "" to disable TCP listener
admin_socket: "~/.local/state/garm/admin.sock"

default_policy: "deny" # deny | ask | allow
ask_timeout: "45s"

aws:
  # Uses classic ~/.aws/config and ~/.aws/credentials on the host (static keys, SSO, assume-role).
  # Agents inside ` + "`garm run`" + ` never see ~/.aws and only talk to garm via agent.sock.
  backend: "aws-cli"

  # Global hard guard — garm will never export ~/.aws profiles matching these patterns.
  deny_credentials:
    - "*-admin"
    - "*-write"

  # Virtual profiles exposed to agents -> mapped to your ~/.aws profile names.
  profiles:
    dev:
      aws_profile: "dev"
      region: "eu-west-1"
      max_ttl: "2h"
    prod:
      aws_profile: "prod-ro"
      # Optional: assume a narrower IAM role with an inline/file session policy
      # role_arn: "arn:aws:iam::111122223333:role/AgentReadOnly"
      # session_policy_file: "~/.config/garm/policies/deny-secrets.json"
      region: "eu-west-1"
      policy: "ask" # always require JIT approval
      max_ttl: "30m"

# Optional working-directory rules applied automatically by ` + "`garm run`" + `.
rules:
  - match: "~/Src/*"
    aws:
      default_profile: "dev"
      allow: ["dev"]
      ask: ["prod"]
`
}
