package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/notify"
	"github.com/jindrichskupa/garm/internal/provider"
	awsprov "github.com/jindrichskupa/garm/internal/provider/aws"
	azureprov "github.com/jindrichskupa/garm/internal/provider/azure"
	gcpprov "github.com/jindrichskupa/garm/internal/provider/gcp"
	"github.com/jindrichskupa/garm/internal/server"
	"github.com/jindrichskupa/garm/internal/session"
)

func newServeCmd(opts *rootOpts) *cobra.Command {
	var (
		reapInterval  time.Duration
		watchInterval time.Duration
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the garmd credential broker daemon",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfgPath := opts.configPath
			if cfgPath == "" {
				cfgPath = config.DefaultPath()
			}
			cfgPath = config.ExpandPath(cfgPath)

			cfg, err := config.LoadOrDefault(cfgPath)
			if err != nil {
				return err
			}
			if opts.adminSocket != "" {
				cfg.AdminSocket = config.ExpandPath(opts.adminSocket)
			}

			logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
			for _, w := range cfg.Warnings() {
				logger.Warn("config warning", "detail", w)
			}

			reg := provider.NewRegistry(
				awsprov.New(cfg.AWS),
				gcpprov.New(cfg.GCP),
				azureprov.New(cfg.Azure),
			)
			mgr := session.NewManager(cfg, reg)
			notifier := notify.New(cfg.Notifications, func(err error) {
				logger.Warn("notification failed", "err", err)
			})
			notifier.SetAskResolver(func(askID string, decision session.AskDecision, ttl time.Duration) error {
				_, err := mgr.ResolveAsk(askID, decision, ttl)
				return err
			})
			mgr.SetAskNotifier(notifier.NotifyAskAsync)

			restoredAudit := 0
			if cfg.AuditFile != "" {
				n, err := mgr.SetAuditFile(cfg.AuditFile)
				if err != nil {
					logger.Warn("failed to load audit file", "path", cfg.AuditFile, "err", err)
				} else {
					restoredAudit = n
				}
			}

			restored := 0
			if cfg.StateFile != "" {
				n, err := mgr.SetStateFile(cfg.StateFile)
				if err != nil {
					logger.Warn("failed to load state file (starting fresh)", "path", cfg.StateFile, "err", err)
				} else {
					restored = n
				}
			}

			var cfgMu sync.RWMutex
			activeCfg := cfg

			srv := server.New(cfg, mgr, reg)
			srv.SetCredErrorHook(func(sess *session.Session, prov, prof string, err error) {
				if !notify.IsLoginExpiredError(err) {
					return
				}
				cfgMu.RLock()
				cur := activeCfg
				cfgMu.RUnlock()
				notifier.NotifyLoginExpiredAsync(sess.Label, prov, prof, notify.LoginHint(cur, prov, prof))
			})

			initialAdminSock := cfg.AdminSocket
			initialAgentSock := cfg.AgentSocket
			initialAgentHTTP := cfg.AgentHTTP

			var reloadMu sync.Mutex
			reload := func() (*config.Config, error) {
				reloadMu.Lock()
				defer reloadMu.Unlock()

				newCfg, err := config.LoadOrDefault(cfgPath)
				if err != nil {
					logger.Error("config reload failed (keeping previous config)", "path", cfgPath, "err", err)
					return nil, err
				}
				if opts.adminSocket != "" {
					newCfg.AdminSocket = config.ExpandPath(opts.adminSocket)
				}
				if newCfg.AdminSocket != initialAdminSock ||
					newCfg.AgentSocket != initialAgentSock ||
					newCfg.AgentHTTP != initialAgentHTTP {
					logger.Warn("listener addresses changed in config; restart garm serve to apply socket/port changes")
					newCfg.AdminSocket = initialAdminSock
					newCfg.AgentSocket = initialAgentSock
					newCfg.AgentHTTP = initialAgentHTTP
				}

				for _, w := range newCfg.Warnings() {
					logger.Warn("config warning", "detail", w)
				}

				reg.Set(awsprov.New(newCfg.AWS))
				reg.Set(gcpprov.New(newCfg.GCP))
				reg.Set(azureprov.New(newCfg.Azure))
				mgr.UpdateConfig(newCfg)
				notifier.UpdateConfig(newCfg.Notifications)
				srv.UpdateConfig(newCfg)
				cfgMu.Lock()
				activeCfg = newCfg
				cfgMu.Unlock()

				logger.Info("config reloaded",
					"path", cfgPath,
					"aws_backend", newCfg.AWS.Backend,
					"aws_profiles", len(newCfg.AWS.Profiles),
					"gcp_profiles", len(newCfg.GCP.Profiles),
					"azure_profiles", len(newCfg.Azure.Profiles),
				)
				return newCfg, nil
			}
			srv.SetReloadFunc(reload)

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			if err := srv.Start(ctx, reapInterval); err != nil {
				return err
			}

			// Watch config file for changes (works reliably across atomic editor saves).
			if watchInterval > 0 {
				go watchConfigFile(ctx, cfgPath, watchInterval, func() {
					_, _ = reload()
				})
			}

			// Also support SIGHUP for explicit reload.
			sighup := make(chan os.Signal, 1)
			signal.Notify(sighup, syscall.SIGHUP)
			defer signal.Stop(sighup)
			go func() {
				for {
					select {
					case <-ctx.Done():
						return
					case <-sighup:
						_, _ = reload()
					}
				}
			}()

			logger.Info("garmd started",
				"config", cfgPath,
				"state_file", cfg.StateFile,
				"restored_sessions", restored,
				"audit_file", cfg.AuditFile,
				"restored_audit", restoredAudit,
				"notify_mode", cfg.Notifications.EffectiveMode(),
				"admin_socket", cfg.AdminSocket,
				"agent_socket", cfg.AgentSocket,
				"agent_http", srv.BoundAgentHTTP(),
				"aws_backend", cfg.AWS.Backend,
				"aws_profiles", len(cfg.AWS.Profiles),
				"gcp_profiles", len(cfg.GCP.Profiles),
				"azure_profiles", len(cfg.Azure.Profiles),
			)

			<-ctx.Done()
			logger.Info("garmd shutting down")

			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := srv.Shutdown(shutdownCtx); err != nil {
				return fmt.Errorf("shutdown: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().DurationVar(&reapInterval, "reap-interval", 5*time.Second, "interval for reaping exited session PIDs")
	cmd.Flags().DurationVar(&watchInterval, "watch-interval", 1500*time.Millisecond, "interval for live config reload polling (0 disables)")
	return cmd
}

func watchConfigFile(ctx context.Context, path string, interval time.Duration, onChange func()) {
	lastHash, lastExists := fileHash(path)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			hash, exists := fileHash(path)
			if exists != lastExists || (exists && hash != lastHash) {
				lastHash = hash
				lastExists = exists
				onChange()
			}
		}
	}
}

func fileHash(path string) ([32]byte, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(data), true
}
