package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/server"
	"github.com/jindrichskupa/garm/internal/session"
)

func newLsCmd(opts *rootOpts) *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"sessions"},
		Short:   "List active agent sessions",
		RunE: func(cmd *cobra.Command, _ []string) error {
			admin, err := opts.adminClient()
			if err != nil {
				return err
			}
			sessions, err := admin.ListSessions(cmd.Context())
			if err != nil {
				return err
			}
			if jsonOut {
				return printJSON(sessions)
			}
			if len(sessions) == 0 {
				fmt.Fprintln(os.Stdout, "No active sessions.")
				return nil
			}

			now := time.Now()
			tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tLABEL\tPID\tSTATE\tGRANTS\tAGE")
			for _, s := range sessions {
				state := "ACTIVE"
				if s.Paused {
					state = "PAUSED"
				}
				fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n",
					s.ID,
					s.Label,
					s.PID,
					state,
					formatGrants(s.Grants, now),
					now.Sub(s.CreatedAt).Round(time.Second),
				)
			}
			return tw.Flush()
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "output as JSON")
	return cmd
}

func newGrantCmd(opts *rootOpts) *cobra.Command {
	var policy string

	cmd := &cobra.Command{
		Use:   "grant <session> <provider:profile> [ttl]",
		Short: "Grant or update a profile permission on a session",
		Args:  cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			admin, err := opts.adminClient()
			if err != nil {
				return err
			}
			ref := args[0]
			target := args[1]
			ttl := ""
			if len(args) == 3 {
				ttl = args[2]
			}

			resp, err := admin.Grant(cmd.Context(), ref, server.GrantRequest{
				Target: target,
				Policy: config.Policy(policy),
				TTL:    ttl,
			})
			if err != nil {
				return err
			}

			ttlDesc := "no expiry"
			if !resp.Grant.ExpiresAt.IsZero() {
				ttlDesc = "expires in " + time.Until(resp.Grant.ExpiresAt).Round(time.Second).String()
			}
			fmt.Fprintf(os.Stdout, "Updated %s (%s): %s -> %s (%s)\n",
				resp.Session.ID, resp.Session.Label, resp.Grant.Target(), resp.Grant.Policy, ttlDesc)
			return nil
		},
	}

	cmd.Flags().StringVar(&policy, "policy", string(config.PolicyAllow), "policy to set (allow, ask, deny)")
	return cmd
}

func newRevokeCmd(opts *rootOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "revoke <session> [provider:profile]",
		Short: "Revoke a specific profile grant or an entire session",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			admin, err := opts.adminClient()
			if err != nil {
				return err
			}
			ref := args[0]
			target := ""
			if len(args) == 2 {
				target = args[1]
			}
			sess, err := admin.Revoke(cmd.Context(), ref, target)
			if err != nil {
				return err
			}
			if target == "" {
				fmt.Fprintf(os.Stdout, "Revoked session %s (%s)\n", sess.ID, sess.Label)
			} else {
				fmt.Fprintf(os.Stdout, "Revoked %s from session %s (%s)\n", target, sess.ID, sess.Label)
			}
			return nil
		},
	}
}

func newPauseCmd(opts *rootOpts, pause bool) *cobra.Command {
	use := "pause <session>"
	short := "Pause credential issuance for a session (kill-switch)"
	if !pause {
		use = "resume <session>"
		short = "Resume credential issuance for a paused session"
	}
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			admin, err := opts.adminClient()
			if err != nil {
				return err
			}
			p := pause
			sess, err := admin.Pause(cmd.Context(), args[0], &p)
			if err != nil {
				return err
			}
			state := "resumed"
			if sess.Paused {
				state = "paused"
			}
			fmt.Fprintf(os.Stdout, "Session %s (%s) %s\n", sess.ID, sess.Label, state)
			return nil
		},
	}
}

func newAsksCmd(opts *rootOpts) *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "asks",
		Short: "List pending JIT approval requests",
		RunE: func(cmd *cobra.Command, _ []string) error {
			admin, err := opts.adminClient()
			if err != nil {
				return err
			}
			asks, err := admin.ListAsks(cmd.Context())
			if err != nil {
				return err
			}
			if jsonOut {
				return printJSON(asks)
			}
			if len(asks) == 0 {
				fmt.Fprintln(os.Stdout, "No pending approval requests.")
				return nil
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "ASK ID\tSESSION\tLABEL\tTARGET\tEXPIRES IN")
			for _, a := range asks {
				rem := time.Until(a.ExpiresAt).Round(time.Second)
				if rem < 0 {
					rem = 0
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s:%s\t%s\n", a.ID, a.SessionID, a.Label, a.Provider, a.Profile, rem)
			}
			return tw.Flush()
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "output as JSON")
	return cmd
}

func newApproveCmd(opts *rootOpts) *cobra.Command {
	var once bool

	cmd := &cobra.Command{
		Use:   "approve <ask-id> [ttl]",
		Short: "Approve a pending JIT ask request",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			admin, err := opts.adminClient()
			if err != nil {
				return err
			}
			ttl := ""
			if len(args) == 2 {
				ttl = args[1]
			}
			decision := session.AskAllow
			if once {
				decision = session.AskAllowOnce
			}
			ask, err := admin.ResolveAsk(cmd.Context(), args[0], server.ResolveAskRequest{
				Decision: decision,
				TTL:      ttl,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stdout, "Approved %s (%s:%s for %s)\n", ask.ID, ask.Provider, ask.Profile, ask.Label)
			return nil
		},
	}

	cmd.Flags().BoolVar(&once, "once", false, "approve only this single fetch without creating a session grant")
	return cmd
}

func newDenyCmd(opts *rootOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "deny <ask-id>",
		Short: "Deny a pending JIT ask request",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			admin, err := opts.adminClient()
			if err != nil {
				return err
			}
			ask, err := admin.ResolveAsk(cmd.Context(), args[0], server.ResolveAskRequest{
				Decision: session.AskDeny,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stdout, "Denied %s (%s:%s for %s)\n", ask.ID, ask.Provider, ask.Profile, ask.Label)
			return nil
		},
	}
}

func newLogsCmd(opts *rootOpts) *cobra.Command {
	var (
		limit   int
		follow  bool
		jsonOut bool
	)

	cmd := &cobra.Command{
		Use:   "logs",
		Short: "View or follow broker audit logs",
		RunE: func(cmd *cobra.Command, _ []string) error {
			admin, err := opts.adminClient()
			if err != nil {
				return err
			}
			printEv := func(ev session.AuditEvent) error {
				if jsonOut {
					return printJSON(ev)
				}
				fmt.Fprintln(os.Stdout, formatAuditEvent(ev))
				return nil
			}
			if follow {
				return admin.StreamLogs(cmd.Context(), limit, printEv)
			}
			events, err := admin.Logs(cmd.Context(), limit)
			if err != nil {
				return err
			}
			for _, ev := range events {
				if err := printEv(ev); err != nil {
					return err
				}
			}
			return nil
		},
	}

	cmd.Flags().IntVarP(&limit, "lines", "n", 50, "number of recent audit entries to display")
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "follow live audit events")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output as JSON / NDJSON")
	return cmd
}

func newStatusCmd(opts *rootOpts) *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show daemon health, active counts, and upstream credsd status",
		RunE: func(cmd *cobra.Command, _ []string) error {
			admin, err := opts.adminClient()
			if err != nil {
				return err
			}
			st, err := admin.Status(cmd.Context())
			if err != nil {
				return err
			}
			if jsonOut {
				return printJSON(st)
			}

			fmt.Fprintf(os.Stdout, "garmd running (uptime %s)\n", (time.Duration(st.UptimeSeconds) * time.Second))
			fmt.Fprintf(os.Stdout, "  admin socket: %s\n", st.AdminSocket)
			if st.AgentSocket != "" {
				fmt.Fprintf(os.Stdout, "  agent socket: %s\n", st.AgentSocket)
			}
			if st.AgentHTTP != "" {
				fmt.Fprintf(os.Stdout, "  agent http:   http://%s\n", st.AgentHTTP)
			}
			fmt.Fprintf(os.Stdout, "  sessions:     %d (pending asks: %d)\n", st.SessionCount, st.PendingAskCount)

			if len(st.Warnings) > 0 {
				fmt.Fprintln(os.Stdout, "\nWarnings:")
				for _, w := range st.Warnings {
					fmt.Fprintf(os.Stdout, "  ! %s\n", w)
				}
			}

			if len(st.Providers) > 0 {
				fmt.Fprintln(os.Stdout, "\nUpstream credentials:")
				tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "PROVIDER\tNAME\tKIND\tSTATE\tEXPIRES\tDETAIL")
				for _, p := range st.Providers {
					exp := "-"
					if !p.ExpiresAt.IsZero() {
						rem := time.Until(p.ExpiresAt).Round(time.Second)
						if rem > 0 {
							exp = rem.String()
						} else {
							exp = "expired"
						}
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
						p.Provider, p.Name, p.Kind, p.State, exp, p.Message)
				}
				_ = tw.Flush()
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "output as JSON")
	return cmd
}

func newInitCmd(opts *rootOpts) *cobra.Command {
	var (
		force   bool
		backend string
	)

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Write a starter configuration file to ~/.config/garm/config.yaml",
		RunE: func(_ *cobra.Command, _ []string) error {
			path := opts.configPath
			if path == "" {
				path = config.DefaultPath()
			}
			path = config.ExpandPath(path)

			if !force {
				if _, err := os.Stat(path); err == nil {
					return fmt.Errorf("config already exists at %s (pass --force to overwrite)", path)
				}
			}
			var content string
			switch backend {
			case "credsd":
				content = config.SampleYAML()
			case "aws-cli":
				content = config.SampleAWSCLIYAML()
			default:
				return fmt.Errorf("unsupported backend %q (must be credsd or aws-cli)", backend)
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				return err
			}
			fmt.Fprintf(os.Stdout, "Wrote starter config (%s backend) to %s\n", backend, path)
			return nil
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing config file")
	cmd.Flags().StringVar(&backend, "backend", "credsd", "AWS backend template (credsd or aws-cli)")
	return cmd
}

func newReloadCmd(opts *rootOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "reload",
		Short: "Trigger an immediate live config reload on garmd",
		RunE: func(cmd *cobra.Command, _ []string) error {
			admin, err := opts.adminClient()
			if err != nil {
				return err
			}
			if err := admin.Reload(cmd.Context()); err != nil {
				return err
			}
			fmt.Fprintln(os.Stdout, "Config reloaded.")
			return nil
		},
	}
}

func formatGrants(grants map[string]*session.Grant, now time.Time) string {
	if len(grants) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(grants))
	for k := range grants {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		g := grants[k]
		if g.ExpiredAt(now) {
			parts = append(parts, fmt.Sprintf("%s=%s(expired)", k, g.Policy))
			continue
		}
		if !g.ExpiresAt.IsZero() {
			rem := g.ExpiresAt.Sub(now).Round(time.Second)
			parts = append(parts, fmt.Sprintf("%s=%s(%s)", k, g.Policy, rem))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s=%s", k, g.Policy))
	}
	return strings.Join(parts, ", ")
}

func formatAuditEvent(ev session.AuditEvent) string {
	ts := ev.Timestamp.Local().Format("15:04:05")
	parts := []string{ts, fmt.Sprintf("%-15s", ev.Event)}
	if ev.Label != "" {
		parts = append(parts, fmt.Sprintf("session=%s(%s)", ev.Label, ev.SessionID))
	} else if ev.SessionID != "" {
		parts = append(parts, "session="+ev.SessionID)
	}
	if ev.Provider != "" && ev.Profile != "" {
		parts = append(parts, fmt.Sprintf("target=%s:%s", ev.Provider, ev.Profile))
	}
	if ev.Decision != "" {
		parts = append(parts, "decision="+ev.Decision)
	}
	if ev.TTL != "" {
		parts = append(parts, "ttl="+ev.TTL)
	}
	if ev.AskID != "" {
		parts = append(parts, "ask="+ev.AskID)
	}
	if ev.Reason != "" {
		parts = append(parts, fmt.Sprintf("reason=%q", ev.Reason))
	}
	if ev.Error != "" {
		parts = append(parts, fmt.Sprintf("err=%q", ev.Error))
	}
	return strings.Join(parts, " ")
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
