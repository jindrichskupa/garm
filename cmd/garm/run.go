package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/jindrichskupa/garm/internal/runner"
	"github.com/jindrichskupa/garm/internal/server"
)

func newRunCmd(opts *rootOpts) *cobra.Command {
	var (
		label          string
		allow          []string
		ask            []string
		deny           []string
		ttl            string
		defaultProfile string
		workDir        string
	)

	cmd := &cobra.Command{
		Use:   "run [flags] -- <command> [args...]",
		Short: "Run a command inside a brokered per-agent credential session",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			admin, err := opts.adminClient()
			if err != nil {
				return err
			}

			wd := workDir
			if wd == "" {
				wd, _ = os.Getwd()
			}
			if label == "" {
				base := filepath.Base(wd)
				if base == "" || base == "." || base == "/" {
					base = filepath.Base(args[0])
				}
				label = fmt.Sprintf("%s:%s", base, filepath.Base(args[0]))
			}

			ctx := cmd.Context()
			created, err := admin.CreateSession(ctx, server.CreateSessionRequest{
				Label:          label,
				PID:            os.Getpid(),
				WorkDir:        wd,
				Allow:          allow,
				Ask:            ask,
				Deny:           deny,
				TTL:            ttl,
				DefaultProfile: defaultProfile,
			})
			if err != nil {
				return err
			}

			// Always revoke the session when `garm run` finishes.
			defer func() {
				cleanCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_, _ = admin.DeleteSession(cleanCtx, created.Session.ID)
			}()

			garmBin, err := os.Executable()
			if err != nil || garmBin == "" {
				garmBin = "garm"
			}

			loadedAWS := make(map[string]bool)
			loadedNames := make([]string, 0, len(created.Profiles))
			for _, p := range created.Profiles {
				if p.Provider == "aws" {
					loadedAWS[p.Name] = true
					loadedNames = append(loadedNames, p.Name)
				}
			}

			defProf := defaultProfile
			if defProf != "" && !loadedAWS[defProf] {
				return fmt.Errorf("profile %q is not loaded in garmd (loaded: %v) — restart `garm serve` after editing config.yaml", defProf, loadedNames)
			}
			if defProf == "" && created.Session != nil {
				defProf = created.Session.DefaultProfile["aws"]
				if defProf != "" && !loadedAWS[defProf] {
					fmt.Fprintf(os.Stderr, "garm: warning: rule default_profile %q is not loaded in garmd (loaded: %v)\n", defProf, loadedNames)
					defProf = ""
				}
			}

			awsCfgPath, err := runner.WriteAWSConfig("", garmBin, created.Profiles, defProf)
			if err != nil {
				return err
			}
			defer func() {
				_ = os.Remove(awsCfgPath)
			}()

			child := exec.Command(args[0], args[1:]...)
			child.Stdin = os.Stdin
			child.Stdout = os.Stdout
			child.Stderr = os.Stderr
			child.Env = runner.SanitizeEnv(os.Environ(), runner.EnvOptions{
				Token:         created.Token,
				AgentSocket:   created.AgentSocket,
				AgentHTTP:     created.AgentHTTP,
				AWSConfigFile: awsCfgPath,
			})

			if err := child.Start(); err != nil {
				return fmt.Errorf("start %s: %w", args[0], err)
			}

			sigCh := make(chan os.Signal, 2)
			signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
			defer signal.Stop(sigCh)

			doneCh := make(chan error, 1)
			go func() {
				doneCh <- child.Wait()
			}()

			var waitErr error
			for {
				select {
				case sig := <-sigCh:
					if child.Process != nil {
						_ = child.Process.Signal(sig)
					}
				case waitErr = <-doneCh:
					if waitErr != nil {
						var ee *exec.ExitError
						if errors.As(waitErr, &ee) {
							return &exitError{code: ee.ExitCode()}
						}
						return waitErr
					}
					return nil
				}
			}
		},
	}

	cmd.Flags().StringVar(&label, "label", "", "human-readable session label")
	cmd.Flags().StringSliceVar(&allow, "allow", nil, "profiles to allow for this session (e.g. scroll,aws:shared)")
	cmd.Flags().StringSliceVar(&ask, "ask", nil, "profiles requiring JIT approval for this session")
	cmd.Flags().StringSliceVar(&deny, "deny", nil, "profiles explicitly denied for this session")
	cmd.Flags().StringVar(&ttl, "ttl", "", "TTL applied to allowed grants (e.g. 2h, 30m)")
	cmd.Flags().StringVar(&defaultProfile, "profile", "", "default AWS profile written to [default]")
	cmd.Flags().StringVar(&workDir, "workdir", "", "override working directory used for config path rules")

	return cmd
}
