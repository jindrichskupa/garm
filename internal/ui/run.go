package ui

import (
	"context"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/jindrichskupa/garm/internal/client"
	"github.com/jindrichskupa/garm/internal/session"
)

// Run launches the interactive Bubble Tea TUI connected to garmd over admin.sock.
func Run(ctx context.Context, admin *client.AdminClient) error {
	m := NewModel(admin)
	p := tea.NewProgram(m, tea.WithAltScreen(), tea.WithContext(ctx))

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	// Subscribe to live /admin/v1/events with automatic reconnect on daemon restart.
	go func() {
		for {
			if streamCtx.Err() != nil {
				return
			}
			firstEvent := true
			err := admin.StreamEvents(streamCtx, func(ev session.AuditEvent) error {
				if firstEvent {
					firstEvent = false
					p.Send(StreamStateMsg{Connected: true})
				}
				p.Send(EventMsg{Event: ev})
				return nil
			})
			if streamCtx.Err() != nil {
				return
			}
			p.Send(StreamStateMsg{Connected: false, Err: err})
			select {
			case <-streamCtx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}()

	_, err := p.Run()
	return err
}
