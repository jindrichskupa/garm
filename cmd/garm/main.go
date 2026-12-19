package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/jindrichskupa/garm/internal/client"
	"github.com/jindrichskupa/garm/internal/config"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

type rootOpts struct {
	configPath  string
	adminSocket string
}

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit status %d", e.code)
}

func main() {
	cmd := newRootCmd()
	if err := cmd.Execute(); err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			if ee.err != nil {
				fmt.Fprintln(os.Stderr, "error:", ee.err)
			}
			os.Exit(ee.code)
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	opts := &rootOpts{}

	root := &cobra.Command{
		Use:           "garm",
		Short:         "Per-agent cloud credential broker",
		Long:          "garm brokers short-lived cloud credentials per agent session with allowlists, TTLs, JIT approval, and kill-switch.",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       fmt.Sprintf("%s (commit %s, built %s)", version, commit, date),
	}

	root.PersistentFlags().StringVarP(&opts.configPath, "config", "c", "", "path to config file (default ~/.config/garm/config.yaml)")
	root.PersistentFlags().StringVar(&opts.adminSocket, "admin-socket", "", "override admin Unix socket path")

	root.AddCommand(
		newServeCmd(opts),
		newRunCmd(opts),
		newCredCmd(),
		newUICmd(opts),
		newLsCmd(opts),
		newGrantCmd(opts),
		newRevokeCmd(opts),
		newPauseCmd(opts, true),
		newPauseCmd(opts, false),
		newAsksCmd(opts),
		newApproveCmd(opts),
		newDenyCmd(opts),
		newLogsCmd(opts),
		newStatusCmd(opts),
		newReloadCmd(opts),
		newInitCmd(opts),
	)

	return root
}

func (o *rootOpts) adminClient() (*client.AdminClient, error) {
	if o.adminSocket != "" {
		return client.NewAdmin(config.ExpandPath(o.adminSocket)), nil
	}
	if env := os.Getenv("GARM_ADMIN_SOCKET"); env != "" {
		return client.NewAdmin(config.ExpandPath(env)), nil
	}
	cfg, err := config.LoadOrDefault(o.configPath)
	if err != nil {
		return nil, err
	}
	return client.NewAdmin(cfg.AdminSocket), nil
}
