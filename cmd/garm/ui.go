package main

import (
	"github.com/spf13/cobra"

	"github.com/jindrichskupa/garm/internal/ui"
)

func newUICmd(opts *rootOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "ui",
		Short: "Launch the interactive Bubble Tea dashboard",
		RunE: func(cmd *cobra.Command, _ []string) error {
			admin, err := opts.adminClient()
			if err != nil {
				return err
			}
			return ui.Run(cmd.Context(), admin)
		},
	}
}
