package notify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/session"
)

const (
	notifyTimeout        = 5 * time.Second
	loginNotifyCooldown  = 2 * time.Minute
	dialogDefaultTTL     = 15 * time.Minute
)

// AskResolver resolves a pending JIT ask from an interactive notification (e.g. macOS dialog).
type AskResolver func(askID string, decision session.AskDecision, ttl time.Duration) error

// Notifier dispatches desktop notifications, interactive macOS approval dialogs,
// or custom command hooks when a JIT ask arrives or an upstream SSO login expires.
type Notifier struct {
	mu              sync.RWMutex
	cfg             config.NotificationsConfig
	goos            string
	lookPath        func(string) (string, error)
	now             func() time.Time
	onError         func(error)
	resolveAsk      AskResolver
	lastLoginNotify map[string]time.Time
}

// New creates a Notifier from cfg.
func New(cfg config.NotificationsConfig, onError func(error)) *Notifier {
	return &Notifier{
		cfg:             cfg,
		goos:            runtime.GOOS,
		lookPath:        exec.LookPath,
		now:             time.Now,
		onError:         onError,
		lastLoginNotify: make(map[string]time.Time),
	}
}

// SetAskResolver wires the callback used when notifications.mode is "dialog".
func (n *Notifier) SetAskResolver(fn AskResolver) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.resolveAsk = fn
}

// UpdateConfig hot-swaps notification settings (called on live config reload).
func (n *Notifier) UpdateConfig(cfg config.NotificationsConfig) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cfg = cfg
}

// NotifyAskAsync sends an approval notification (or opens an interactive macOS dialog)
// in a background goroutine so the broker never blocks.
func (n *Notifier) NotifyAskAsync(ask session.PendingAsk) {
	go func() {
		n.mu.RLock()
		isDialog := n.cfg.IsEnabled() && n.cfg.Command == "" && n.cfg.EffectiveMode() == "dialog" && n.goos == "darwin"
		n.mu.RUnlock()

		timeout := notifyTimeout
		if isDialog {
			if rem := time.Until(ask.ExpiresAt); rem > 0 {
				timeout = rem + 5*time.Second
			} else {
				timeout = 50 * time.Second
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := n.NotifyAsk(ctx, ask); err != nil && n.onError != nil {
			n.onError(err)
		}
	}()
}

// NotifyAsk synchronously dispatches a notification or interactive approval dialog for ask.
func (n *Notifier) NotifyAsk(ctx context.Context, ask session.PendingAsk) error {
	n.mu.RLock()
	cfg := n.cfg
	goos := n.goos
	lookPath := n.lookPath
	resolver := n.resolveAsk
	n.mu.RUnlock()

	if !cfg.IsEnabled() {
		return nil
	}

	target := ask.Provider + ":" + ask.Profile
	title := "garm — Approval required"
	subtitle := fmt.Sprintf("%s → %s", ask.Label, target)
	rem := time.Until(ask.ExpiresAt).Round(time.Second)
	if rem < 1*time.Second {
		rem = 1 * time.Second
	}
	message := fmt.Sprintf("Run `garm ui` or `garm approve %s 15m` (%s)", ask.ID, rem)

	if cmdStr := strings.TrimSpace(cfg.Command); cmdStr != "" {
		return runCustomCommand(ctx, cmdStr, []string{
			"GARM_EVENT=ask_created",
			"GARM_ASK_ID=" + ask.ID,
			"GARM_SESSION_ID=" + ask.SessionID,
			"GARM_LABEL=" + ask.Label,
			"GARM_PROVIDER=" + ask.Provider,
			"GARM_PROFILE=" + ask.Profile,
			"GARM_TARGET=" + target,
			"GARM_EXPIRES_AT=" + ask.ExpiresAt.Format(time.RFC3339),
			"GARM_NOTIFY_TITLE=" + title,
			"GARM_NOTIFY_SUBTITLE=" + subtitle,
			"GARM_NOTIFY_MESSAGE=" + message,
		})
	}

	if cfg.EffectiveMode() == "dialog" && goos == "darwin" {
		return n.notifyDarwinDialog(ctx, lookPath, resolver, ask, rem)
	}

	return dispatchBanner(ctx, goos, lookPath, "garm-"+ask.ID, title, subtitle, message, cfg.Sound)
}

// NotifyLoginExpiredAsync alerts the user when an agent credential fetch fails due to an
// expired AWS SSO or credsd login session. Notifications are rate-limited per target.
func (n *Notifier) NotifyLoginExpiredAsync(label, provName, profile, loginCmd string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
		defer cancel()
		if err := n.NotifyLoginExpired(ctx, label, provName, profile, loginCmd); err != nil && n.onError != nil {
			n.onError(err)
		}
	}()
}

// NotifyLoginExpired synchronously sends a rate-limited notification about an expired upstream login.
func (n *Notifier) NotifyLoginExpired(ctx context.Context, label, provName, profile, loginCmd string) error {
	target := provName + ":" + profile

	n.mu.Lock()
	cfg := n.cfg
	goos := n.goos
	lookPath := n.lookPath
	now := n.now()
	if !cfg.IsEnabled() {
		n.mu.Unlock()
		return nil
	}
	if last, ok := n.lastLoginNotify[target]; ok && now.Sub(last) < loginNotifyCooldown {
		n.mu.Unlock()
		return nil
	}
	n.lastLoginNotify[target] = now
	n.mu.Unlock()

	title := "garm — Login expired"
	subtitle := fmt.Sprintf("%s → %s", label, target)
	if label == "" {
		subtitle = target
	}
	message := fmt.Sprintf("Run: %s", loginCmd)

	if cmdStr := strings.TrimSpace(cfg.Command); cmdStr != "" {
		return runCustomCommand(ctx, cmdStr, []string{
			"GARM_EVENT=login_expired",
			"GARM_LABEL=" + label,
			"GARM_PROVIDER=" + provName,
			"GARM_PROFILE=" + profile,
			"GARM_TARGET=" + target,
			"GARM_LOGIN_CMD=" + loginCmd,
			"GARM_NOTIFY_TITLE=" + title,
			"GARM_NOTIFY_SUBTITLE=" + subtitle,
			"GARM_NOTIFY_MESSAGE=" + message,
		})
	}

	return dispatchBanner(ctx, goos, lookPath, "garm-login-"+target, title, subtitle, message, cfg.Sound)
}

// IsLoginExpiredError reports whether an upstream provider error indicates an expired SSO/credsd session.
func IsLoginExpiredError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"sso session",
		"sso token",
		"token has expired",
		"expiredtoken",
		"unauthorizedexception",
		"aws sso login",
		"creds login",
		"gcloud auth login",
		"reauthentication failed",
		"invalid_grant",
		"do not have an active account",
		"az login",
		"aadsts",
		"no subscriptions found",
		"needs login",
		"login required",
		"session has expired",
		"refresh token",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// LoginHint returns the recommended shell command to renew the expired upstream login.
func LoginHint(cfg *config.Config, provName, profile string) string {
	switch provName {
	case "aws":
		if cfg != nil {
			if prof, ok := cfg.AWS.Profiles[profile]; ok {
				if cfg.AWS.EffectiveBackend(prof) == "aws-cli" {
					return "aws sso login --profile " + prof.Credential
				}
				return "creds login"
			}
		}
		return "aws sso login"
	case "gcp":
		if cfg != nil {
			if prof, ok := cfg.GCP.Profiles[profile]; ok && prof.Account != "" {
				return "gcloud auth login " + prof.Account
			}
		}
		return "gcloud auth login"
	case "azure":
		if cfg != nil {
			if prof, ok := cfg.Azure.Profiles[profile]; ok && prof.Tenant != "" {
				return "az login --tenant " + prof.Tenant
			}
		}
		return "az login"
	default:
		return "re-authenticate upstream credentials"
	}
}

func (n *Notifier) notifyDarwinDialog(
	ctx context.Context,
	lookPath func(string) (string, error),
	resolver AskResolver,
	ask session.PendingAsk,
	remaining time.Duration,
) error {
	bin, err := lookPath("osascript")
	if err != nil {
		return nil
	}

	ttlSec := int(remaining.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}

	target := ask.Provider + ":" + ask.Profile
	dialogMsg := fmt.Sprintf("Agent %q requested credentials for %s.\n\nAsk ID: %s (expires in %ds)",
		ask.Label, target, ask.ID, ttlSec)

	args := []string{
		"-e", "on run argv",
		"-e", "set msg to item 1 of argv",
		"-e", "set ttlSec to (item 2 of argv) as integer",
		"-e", "try",
		"-e", `set res to display dialog msg with title "garm — Approval required" buttons {"Deny", "Allow 15m", "Allow"} default button "Allow 15m" cancel button "Deny" with icon caution giving up after ttlSec`,
		"-e", "if gave up of res then",
		"-e", `return "timeout"`,
		"-e", "end if",
		"-e", "return button returned of res",
		"-e", "on error number -128",
		"-e", `return "Deny"`,
		"-e", "end try",
		"-e", "end run",
		"--", dialogMsg, strconv.Itoa(ttlSec),
	}

	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("osascript dialog failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	choice := strings.TrimSpace(string(out))
	if resolver == nil || choice == "" || choice == "timeout" {
		return nil
	}

	var resolveErr error
	switch choice {
	case "Allow 15m":
		resolveErr = resolver(ask.ID, session.AskAllow, dialogDefaultTTL)
	case "Allow":
		resolveErr = resolver(ask.ID, session.AskAllow, 0)
	case "Deny":
		resolveErr = resolver(ask.ID, session.AskDeny, 0)
	default:
		return nil
	}

	// Ignore ErrAskNotFound if the operator already resolved the ask via `garm ui` or CLI.
	if errors.Is(resolveErr, session.ErrAskNotFound) {
		return nil
	}
	return resolveErr
}

func runCustomCommand(ctx context.Context, cmdStr string, extraEnv []string) error {
	cmd := exec.CommandContext(ctx, "sh", "-c", cmdStr)
	cmd.Env = append(os.Environ(), extraEnv...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("notify command failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func dispatchBanner(ctx context.Context, goos string, lookPath func(string) (string, error), group, title, subtitle, message, sound string) error {
	switch goos {
	case "darwin":
		return notifyDarwin(ctx, lookPath, group, title, subtitle, message, sound)
	case "linux":
		return notifyLinux(ctx, lookPath, title, subtitle, message)
	default:
		return nil
	}
}

func notifyDarwin(ctx context.Context, lookPath func(string) (string, error), group, title, subtitle, message, sound string) error {
	var firstErr error

	// Prefer built-in osascript (using argv so it's immune to escaping/injection).
	// Homebrew's terminal-notifier often fails with exit 3 on modern macOS unless
	// explicitly granted notification permission in System Settings.
	if bin, err := lookPath("osascript"); err == nil {
		var args []string
		if sound != "" {
			args = []string{
				"-e", "on run argv",
				"-e", "display notification (item 1 of argv) with title (item 2 of argv) subtitle (item 3 of argv) sound name (item 4 of argv)",
				"-e", "end run",
				"--", message, title, subtitle, sound,
			}
		} else {
			args = []string{
				"-e", "on run argv",
				"-e", "display notification (item 1 of argv) with title (item 2 of argv) subtitle (item 3 of argv)",
				"-e", "end run",
				"--", message, title, subtitle,
			}
		}
		if out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput(); err == nil {
			return nil
		} else {
			firstErr = fmt.Errorf("osascript notification failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}

	// Fallback to terminal-notifier if osascript is unavailable or failed.
	if bin, err := lookPath("terminal-notifier"); err == nil {
		args := []string{
			"-title", title,
			"-subtitle", subtitle,
			"-message", message,
			"-group", group,
		}
		if sound != "" {
			args = append(args, "-sound", sound)
		}
		if out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput(); err == nil {
			return nil
		} else if firstErr == nil {
			firstErr = fmt.Errorf("terminal-notifier failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	return firstErr
}

func notifyLinux(ctx context.Context, lookPath func(string) (string, error), title, subtitle, message string) error {
	bin, err := lookPath("notify-send")
	if err != nil {
		return nil
	}
	body := subtitle + "\n" + message
	if out, err := exec.CommandContext(ctx, bin, "-u", "critical", title, body).CombinedOutput(); err != nil {
		return fmt.Errorf("notify-send failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
