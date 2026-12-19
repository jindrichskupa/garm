package ui

import "github.com/charmbracelet/lipgloss"

type styles struct {
	header        lipgloss.Style
	title         lipgloss.Style
	badgeOK       lipgloss.Style
	badgeWarn     lipgloss.Style
	badgeErr      lipgloss.Style
	badgeAsk      lipgloss.Style
	bannerWarn    lipgloss.Style
	bannerAsk     lipgloss.Style
	pane          lipgloss.Style
	paneFocused   lipgloss.Style
	paneTitle     lipgloss.Style
	selectedRow   lipgloss.Style
	normalRow     lipgloss.Style
	muted         lipgloss.Style
	allow         lipgloss.Style
	ask           lipgloss.Style
	deny          lipgloss.Style
	paused        lipgloss.Style
	active        lipgloss.Style
	footer        lipgloss.Style
	flashOK       lipgloss.Style
	flashErr      lipgloss.Style
}

func defaultStyles() styles {
	return styles{
		header: lipgloss.NewStyle().
			Bold(true).
			Padding(0, 1),
		title: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("86")),
		badgeOK: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("42")),
		badgeWarn: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("214")),
		badgeErr: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("196")),
		badgeAsk: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("0")).
			Background(lipgloss.Color("214")).
			Padding(0, 1),
		bannerWarn: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("214")).
			Foreground(lipgloss.Color("214")).
			Padding(0, 1),
		bannerAsk: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("208")).
			Padding(0, 1),
		pane: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("240")).
			Padding(0, 1),
		paneFocused: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("86")).
			Padding(0, 1),
		paneTitle: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("252")),
		selectedRow: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("230")).
			Background(lipgloss.Color("237")),
		normalRow: lipgloss.NewStyle().
			Foreground(lipgloss.Color("252")),
		muted: lipgloss.NewStyle().
			Foreground(lipgloss.Color("243")),
		allow: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("42")),
		ask: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("214")),
		deny: lipgloss.NewStyle().
			Foreground(lipgloss.Color("196")),
		paused: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("214")),
		active: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("42")),
		footer: lipgloss.NewStyle().
			Foreground(lipgloss.Color("245")).
			Padding(0, 1),
		flashOK: lipgloss.NewStyle().
			Foreground(lipgloss.Color("42")).
			Padding(0, 1),
		flashErr: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("196")).
			Padding(0, 1),
	}
}
