package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/jindrichskupa/garm/internal/client"
	"github.com/jindrichskupa/garm/internal/provider"
	"github.com/jindrichskupa/garm/internal/runner"
	"github.com/jindrichskupa/garm/internal/server"
)

func newRunCmd(opts *rootOpts) *cobra.Command {
	var (
		label             string
		allow             []string
		ask               []string
		deny              []string
		ttl               string
		defaultProfile    string
		defaultGCPProfile string
		workDir           string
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
				Label:             label,
				PID:               os.Getpid(),
				WorkDir:           wd,
				Allow:             allow,
				Ask:               ask,
				Deny:              deny,
				TTL:               ttl,
				DefaultProfile:    defaultProfile,
				DefaultGCPProfile: defaultGCPProfile,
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
			loadedAWSNames := make([]string, 0)
			loadedGCP := make(map[string]provider.ProfileMeta)
			loadedGCPNames := make([]string, 0)
			for _, p := range created.Profiles {
				switch p.Provider {
				case "aws":
					loadedAWS[p.Name] = true
					loadedAWSNames = append(loadedAWSNames, p.Name)
				case "gcp":
					loadedGCP[p.Name] = p
					loadedGCPNames = append(loadedGCPNames, p.Name)
				}
			}

			// Resolve AWS default profile.
			defAWS := ""
			if defaultProfile != "" && !strings.HasPrefix(defaultProfile, "gcp:") {
				defAWS = strings.TrimPrefix(defaultProfile, "aws:")
				if !loadedAWS[defAWS] {
					return fmt.Errorf("aws profile %q is not loaded in garmd (loaded: %v) — check config.yaml", defAWS, loadedAWSNames)
				}
			}
			if defAWS == "" && created.Session != nil {
				defAWS = created.Session.DefaultProfile["aws"]
				if defAWS != "" && !loadedAWS[defAWS] {
					fmt.Fprintf(os.Stderr, "garm: warning: rule aws default_profile %q is not loaded in garmd (loaded: %v)\n", defAWS, loadedAWSNames)
					defAWS = ""
				}
			}

			awsCfgPath, err := runner.WriteAWSConfig("", garmBin, created.Profiles, defAWS)
			if err != nil {
				return err
			}
			defer func() {
				_ = os.Remove(awsCfgPath)
			}()

			// Resolve GCP default profile and start per-session isolated CLOUDSDK_CONFIG + GCE metadata shim.
			defGCP := strings.TrimPrefix(defaultGCPProfile, "gcp:")
			if defGCP == "" && strings.HasPrefix(defaultProfile, "gcp:") {
				defGCP = strings.TrimPrefix(defaultProfile, "gcp:")
			}
			if defGCP != "" {
				if _, ok := loadedGCP[defGCP]; !ok {
					return fmt.Errorf("gcp profile %q is not loaded in garmd (loaded: %v) — check config.yaml", defGCP, loadedGCPNames)
				}
			} else if created.Session != nil {
				defGCP = created.Session.DefaultProfile["gcp"]
				if defGCP != "" {
					if _, ok := loadedGCP[defGCP]; !ok {
						fmt.Fprintf(os.Stderr, "garm: warning: rule gcp default_profile %q is not loaded in garmd (loaded: %v)\n", defGCP, loadedGCPNames)
						defGCP = ""
					}
				}
			}

			var gcloudDir, gcpProject, gceMetaAddr string
			if len(loadedGCP) > 0 {
				var gcpAccount string
				if meta, ok := loadedGCP[defGCP]; ok {
					gcpProject = meta.Project
					gcpAccount = meta.Account
				}
				gcloudDir, err = runner.WriteGCloudConfig("", gcpProject, gcpAccount)
				if err != nil {
					return err
				}
				defer func() {
					_ = os.RemoveAll(gcloudDir)
				}()

				agentClient := client.NewAgent(created.AgentSocket, created.AgentHTTP, created.Token)
				metaSrv, err := runner.StartGCEMetadataServer(created.Profiles, defGCP, func(reqCtx context.Context, prof string) (*provider.Credential, error) {
					raw, err := agentClient.FetchCredential(reqCtx, "gcp", prof)
					if err != nil {
						return nil, err
					}
					var cred provider.Credential
					if err := json.Unmarshal(raw, &cred); err != nil {
						return nil, err
					}
					return &cred, nil
				})
				if err != nil {
					return err
				}
				defer func() {
					_ = metaSrv.Close()
				}()
				gceMetaAddr = metaSrv.Addr()
			}

			child := exec.Command(args[0], args[1:]...)
			child.Stdin = os.Stdin
			child.Stdout = os.Stdout
			child.Stderr = os.Stderr
			child.Env = runner.SanitizeEnv(os.Environ(), runner.EnvOptions{
				Token:           created.Token,
				AgentSocket:     created.AgentSocket,
				AgentHTTP:       created.AgentHTTP,
				AWSConfigFile:   awsCfgPath,
				GCloudConfigDir: gcloudDir,
				GCPProject:      gcpProject,
				GCEMetadataAddr: gceMetaAddr,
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
	cmd.Flags().StringSliceVar(&allow, "allow", nil, "profiles to allow for this session (e.g. scroll,aws:shared,gcp:dev)")
	cmd.Flags().StringSliceVar(&ask, "ask", nil, "profiles requiring JIT approval for this session")
	cmd.Flags().StringSliceVar(&deny, "deny", nil, "profiles explicitly denied for this session")
	cmd.Flags().StringVar(&ttl, "ttl", "", "TTL applied to allowed grants (e.g. 2h, 30m)")
	cmd.Flags().StringVar(&defaultProfile, "profile", "", "default AWS profile written to [default] (or gcp:<profile>)")
	cmd.Flags().StringVar(&defaultGCPProfile, "gcp-profile", "", "default GCP profile for gcloud and Terraform GCE metadata")
	cmd.Flags().StringVar(&workDir, "workdir", "", "override working directory used for config path rules")

	return cmd
}
