package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/jindrichskupa/garm/internal/client"
	"github.com/jindrichskupa/garm/internal/provider"
)

func newCredCmd() *cobra.Command {
	var (
		socketPath string
		httpAddr   string
		token      string
		resource   string
		rawToken   bool
	)

	cmd := &cobra.Command{
		Use:   "cred <provider> <profile>",
		Short: "Fetch a short-lived credential (AWS credential_process, GCP, or Azure access token)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			prov, profile := args[0], args[1]

			sock := socketPath
			if sock == "" {
				sock = os.Getenv("GARM_SOCKET")
			}
			addr := httpAddr
			if addr == "" {
				addr = os.Getenv("GARM_ADDR")
			}
			tok := token
			if tok == "" {
				tok = os.Getenv("GARM_TOKEN")
			}

			agent := client.NewAgent(sock, addr, tok)
			data, err := agent.FetchCredentialWithResource(cmd.Context(), prov, profile, resource)
			if err != nil {
				return err
			}
			if rawToken {
				var cred provider.Credential
				if err := json.Unmarshal(data, &cred); err != nil {
					return fmt.Errorf("decode credential JSON: %w", err)
				}
				if cred.AccessToken == "" {
					return errors.New("credential response does not contain an access_token")
				}
				_, err = fmt.Fprintln(os.Stdout, cred.AccessToken)
				return err
			}
			_, err = fmt.Fprintln(os.Stdout, string(data))
			return err
		},
	}

	cmd.Flags().StringVar(&socketPath, "socket", "", "agent Unix socket path (defaults to $GARM_SOCKET)")
	cmd.Flags().StringVar(&httpAddr, "addr", "", "agent HTTP loopback URL (defaults to $GARM_ADDR)")
	cmd.Flags().StringVar(&token, "token", "", "session token (defaults to $GARM_TOKEN)")
	cmd.Flags().StringVar(&resource, "resource", "", "optional resource audience (e.g. https://storage.azure.com/ for Azure)")
	cmd.Flags().BoolVar(&rawToken, "raw", false, "print only the raw OAuth2 access_token (for GCP/Azure)")
	return cmd
}
