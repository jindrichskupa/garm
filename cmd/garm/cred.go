package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/jindrichskupa/garm/internal/client"
)

func newCredCmd() *cobra.Command {
	var (
		socketPath string
		httpAddr   string
		token      string
	)

	cmd := &cobra.Command{
		Use:   "cred <provider> <profile>",
		Short: "Fetch a short-lived credential for AWS credential_process",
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
			data, err := agent.FetchCredential(cmd.Context(), prov, profile)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(os.Stdout, string(data))
			return err
		},
	}

	cmd.Flags().StringVar(&socketPath, "socket", "", "agent Unix socket path (defaults to $GARM_SOCKET)")
	cmd.Flags().StringVar(&httpAddr, "addr", "", "agent HTTP loopback URL (defaults to $GARM_ADDR)")
	cmd.Flags().StringVar(&token, "token", "", "session token (defaults to $GARM_TOKEN)")
	return cmd
}
