package notify

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/session"
)

const notifyTimeout = 5 * time.Second

// Notifier dispatches desktop or custom command notifications when a JIT ask arrives.
type Notifier struct {
	mu       sync.RWMutex
	cfg      config.NotificationsConfig
	goos     string
	lookPath func(string) (string, error)
	onError  func(error)
}

// New creates a Notifier from cfg.
func New(cfg config.NotificationsConfig, onError func(error)) *Notifier {
	return &Notifier{
		cfg:      cfg,
		goos:     runtime.GOOS,
		lookPath: exec.LookPath,
		onError:  onError,
	}
}

// UpdateConfig hot-swaps notification settings (called on live config reload).
func (n *Notifier) UpdateConfig(cfg config.NotificationsConfig) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cfg = cfg
}

// NotifyAskAsync sends an approval notification in a background goroutine so the broker never blocks.
func (n *Notifier) NotifyAskAsync(ask session.PendingAsk) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
		defer cancel()
		if err := n.NotifyAsk(ctx, ask); err != nil && n.onError != nil {
			n.onError(err)
		}
	}()
}

// NotifyAsk synchronously dispatches a notification for ask.
func (n *Notifier) NotifyAsk(ctx context.Context, ask session.PendingAsk) error {
	n.mu.RLock()
	cfg := n.cfg
	goos := n.goos
	lookPath := n.lookPath
	n.mu.RUnlock()

	if !cfg.IsEnabled() {
		return nil
	}

	target := ask.Provider + ":" + ask.Profile
	title := "garm — Approval required"
	subtitle := fmt.Sprintf("%s → %s", ask.Label, target)
	rem := time.Until(ask.ExpiresAt).Round(time.Second)
	if rem < 0 {
		rem = 0
	}
	message := fmt.Sprintf("Run `garm ui` or `garm approve %s 15m` (%s)", ask.ID, rem)

	if cmdStr := strings.TrimSpace(cfg.Command); cmdStr != "" {
		cmd := exec.CommandContext(ctx, "sh", "-c", cmdStr)
		cmd.Env = append(os.Environ(),
			"GARM_ASK_ID="+ask.ID,
			"GARM_SESSION_ID="+ask.SessionID,
			"GARM_LABEL="+ask.Label,
			"GARM_PROVIDER="+ask.Provider,
			"GARM_PROFILE="+ask.Profile,
			"GARM_TARGET="+target,
			"GARM_EXPIRES_AT="+ask.ExpiresAt.Format(time.RFC3339),
			"GARM_NOTIFY_TITLE="+title,
			"GARM_NOTIFY_SUBTITLE="+subtitle,
			"GARM_NOTIFY_MESSAGE="+message,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("notify command failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	switch goos {
	case "darwin":
		return notifyDarwin(ctx, lookPath, ask.ID, title, subtitle, message, cfg.Sound)
	case "linux":
		return notifyLinux(ctx, lookPath, title, subtitle, message)
	default:
		return nil
	}
}

func notifyDarwin(ctx context.Context, lookPath func(string) (string, error), askID, title, subtitle, message, sound string) error {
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
			"-group", "garm-" + askID,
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
