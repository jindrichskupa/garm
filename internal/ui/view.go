package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/jindrichskupa/garm/internal/config"
	"github.com/jindrichskupa/garm/internal/session"
)

// View renders the entire garm TUI dashboard.
func (m *Model) View() string {
	width := m.width
	if width < 60 {
		width = 60
	}
	height := m.height
	if height < 20 {
		height = 20
	}

	var sections []string

	// 1. Header bar.
	sections = append(sections, m.renderHeader())

	// 2. Upstream credsd health warning banner (when any SSO/credential is expired or needs creds login).
	if warn := m.renderProviderBanner(width); warn != "" {
		sections = append(sections, warn)
	}

	// 3. Pending JIT ask queue banner (prominently shown whenever asks are waiting).
	if len(m.asks) > 0 {
		sections = append(sections, m.renderAsksPane(width))
	}

	// 4. Main middle area: Sessions (left) + Profile Checkboxes (right).
	mainHeight := max(8, height-14)
	if len(m.asks) > 0 {
		mainHeight = max(6, mainHeight-min(len(m.asks)+3, 6))
	}

	contentW := width - 2
	leftW := max(28, (contentW-2)/2)
	rightW := max(28, contentW-leftW-2)

	sessPane := m.renderSessionsPane(leftW, mainHeight)
	profPane := m.renderProfilesPane(rightW, mainHeight)
	sections = append(sections, lipgloss.JoinHorizontal(lipgloss.Top, sessPane, profPane))

	// 5. Audit log pane.
	auditRows := max(4, height-lipgloss.Height(strings.Join(sections, "\n"))-4)
	sections = append(sections, m.renderAuditPane(contentW, auditRows))

	// 6. Flash message + keybinding legend.
	if m.flash != "" {
		if m.flashErr {
			sections = append(sections, m.styles.flashErr.Render("Error: "+m.flash))
		} else {
			sections = append(sections, m.styles.flashOK.Render(m.flash))
		}
	}
	sections = append(sections, m.renderFooter())

	return strings.Join(sections, "\n")
}

func (m *Model) renderHeader() string {
	var statusBadge string
	if m.connected {
		statusBadge = m.styles.badgeOK.Render("● CONNECTED")
	} else {
		msg := "● DISCONNECTED"
		if m.lastErr != "" {
			msg += " (" + truncate(m.lastErr, 48) + ")"
		}
		statusBadge = m.styles.badgeErr.Render(msg)
	}

	parts := []string{
		m.styles.title.Render("garm"),
		statusBadge,
		m.styles.muted.Render(fmt.Sprintf("sessions:%d", len(m.sessions))),
	}

	if len(m.asks) > 0 {
		parts = append(parts, m.styles.badgeAsk.Render(fmt.Sprintf("PENDING ASKS: %d", len(m.asks))))
	}

	if m.status != nil {
		if bad := expiredProviderItems(m.status, m.now()); len(bad) == 0 && len(m.status.Providers) > 0 {
			parts = append(parts, m.styles.badgeOK.Render(fmt.Sprintf("upstream:%d ok", len(m.status.Providers))))
		}
	}

	return m.styles.header.Render(strings.Join(parts, "  "))
}

func (m *Model) renderProviderBanner(width int) string {
	bad := expiredProviderItems(m.status, m.now())
	if len(bad) == 0 {
		return ""
	}

	var lines []string
	for _, item := range bad {
		detail := item.Message
		if detail == "" {
			switch strings.ToLower(item.State) {
			case "needs_login", "expired":
				detail = "needs creds login"
			default:
				detail = item.State
			}
		}
		lines = append(lines, fmt.Sprintf("! %s (%s): %s", item.Name, item.State, detail))
	}
	return m.styles.bannerWarn.Width(width - 2).Render(strings.Join(lines, "\n"))
}

func (m *Model) renderAsksPane(width int) string {
	now := m.now()
	var lines []string
	title := m.styles.ask.Render(fmt.Sprintf("Pending JIT Approvals (%d)  [a] allow  [1] 15m  [o] once  [d] deny", len(m.asks)))
	lines = append(lines, title)

	for i, ask := range m.asks {
		rem := ask.ExpiresAt.Sub(now).Round(time.Second)
		if rem < 0 {
			rem = 0
		}
		cursor := "  "
		if i == m.selectedAsk {
			cursor = "▸ "
		}
		line := fmt.Sprintf("%s%s  %-18s  %s:%s  (expires in %s)",
			cursor, ask.ID, truncate(ask.Label, 18), ask.Provider, ask.Profile, rem)
		if i == m.selectedAsk && m.focus == focusAsks {
			lines = append(lines, m.styles.selectedRow.Render(line))
		} else {
			lines = append(lines, line)
		}
	}

	style := m.styles.bannerAsk
	if m.focus == focusAsks {
		style = m.styles.paneFocused
	}
	return style.Width(width - 2).Render(strings.Join(lines, "\n"))
}

func (m *Model) renderSessionsPane(width, height int) string {
	now := m.now()
	var lines []string
	lines = append(lines, m.styles.paneTitle.Render("Sessions"))

	if len(m.sessions) == 0 {
		lines = append(lines, m.styles.muted.Render("No active sessions. Start one with `garm run -- <cmd>`."))
	} else {
		maxRows := max(1, height-2)
		start := 0
		if m.selectedSess >= maxRows {
			start = m.selectedSess - maxRows + 1
		}
		end := min(len(m.sessions), start+maxRows)

		for i := start; i < end; i++ {
			s := m.sessions[i]
			cursor := "  "
			if i == m.selectedSess {
				cursor = "▸ "
			}
			state := m.styles.active.Render("●")
			if s.Paused {
				state = m.styles.paused.Render("❚❚")
			}

			allowCount := 0
			for _, g := range s.Grants {
				if g.Policy == config.PolicyAllow && !g.ExpiredAt(now) {
					allowCount++
				}
			}

			age := now.Sub(s.CreatedAt).Round(time.Second)
			if age < 0 {
				age = 0
			}
			// Truncate plain text before styling so ANSI escape codes don't skew visible width.
			meta := fmt.Sprintf("%-16s pid:%-6d allow:%d  %s",
				truncate(s.Label, 16), s.PID, allowCount, age)
			meta = truncate(meta, max(10, width-8))
			row := fmt.Sprintf("%s%s %s", cursor, state, meta)
			if i == m.selectedSess {
				lines = append(lines, m.styles.selectedRow.Render(row))
			} else {
				lines = append(lines, m.styles.normalRow.Render(row))
			}
		}
	}

	style := m.styles.pane
	if m.focus == focusSessions {
		style = m.styles.paneFocused
	}
	return style.Width(width).Height(height).Render(strings.Join(lines, "\n"))
}

func (m *Model) renderProfilesPane(width, height int) string {
	now := m.now()
	var lines []string

	sess, hasSess := m.currentSession()
	if hasSess {
		state := "ACTIVE"
		if sess.Paused {
			state = "PAUSED"
		}
		lines = append(lines, m.styles.paneTitle.Render(fmt.Sprintf("Profiles — %s [%s]", truncate(sess.Label, 20), state)))
	} else {
		lines = append(lines, m.styles.paneTitle.Render("Profiles"))
	}

	if !hasSess {
		lines = append(lines, m.styles.muted.Render("Select a session to toggle profiles."))
	} else if len(m.profiles) == 0 {
		lines = append(lines, m.styles.muted.Render("No profiles configured in config.yaml."))
	} else {
		maxRows := max(1, height-2)
		start := 0
		if m.selectedProf >= maxRows {
			start = m.selectedProf - maxRows + 1
		}
		end := min(len(m.profiles), start+maxRows)

		for i := start; i < end; i++ {
			prof := m.profiles[i]
			cursor := "  "
			if i == m.selectedProf && m.focus == focusProfiles {
				cursor = "▸ "
			}

			var box, detail string
			if prof.Denied {
				box = m.styles.deny.Render("[!]")
				detail = m.styles.deny.Render("blocked by deny_credentials")
			} else {
				pol, grant := m.effectiveProfilePolicy(sess, prof)
				switch pol {
				case config.PolicyAllow:
					box = m.styles.allow.Render("[x]")
					if grant != nil && !grant.ExpiresAt.IsZero() {
						rem := grant.ExpiresAt.Sub(now).Round(time.Second)
						if rem < 0 {
							rem = 0
						}
						detail = m.styles.allow.Render("allow (" + rem.String() + ")")
					} else {
						detail = m.styles.allow.Render("allow")
					}
				case config.PolicyAsk:
					box = m.styles.ask.Render("[?]")
					if grant != nil && grant.ExpiredAt(now) {
						detail = m.styles.ask.Render("ask (expired)")
					} else {
						detail = m.styles.ask.Render("ask (JIT)")
					}
				default:
					box = m.styles.muted.Render("[ ]")
					if grant != nil && grant.ExpiredAt(now) {
						detail = m.styles.muted.Render("expired")
					} else {
						detail = m.styles.muted.Render("deny")
					}
				}
			}

			name := fmt.Sprintf("%s:%s", prof.Provider, prof.Name)
			row := fmt.Sprintf("%s%s %-16s %s", cursor, box, truncate(name, 16), detail)
			if i == m.selectedProf && m.focus == focusProfiles {
				lines = append(lines, m.styles.selectedRow.Render(row))
			} else {
				lines = append(lines, row)
			}
		}
	}

	style := m.styles.pane
	if m.focus == focusProfiles {
		style = m.styles.paneFocused
	}
	return style.Width(width).Height(height).Render(strings.Join(lines, "\n"))
}

func (m *Model) renderAuditPane(width, rows int) string {
	var lines []string
	lines = append(lines, m.styles.paneTitle.Render("Audit Log"))

	if len(m.logs) == 0 {
		lines = append(lines, m.styles.muted.Render("Waiting for broker events..."))
	} else {
		maxLines := max(1, rows-1)
		start := 0
		if len(m.logs) > maxLines {
			start = len(m.logs) - maxLines
		}
		for _, ev := range m.logs[start:] {
			lines = append(lines, m.formatAuditLine(ev, width-4))
		}
	}

	return m.styles.pane.Width(width).Render(strings.Join(lines, "\n"))
}

func (m *Model) formatAuditLine(ev session.AuditEvent, maxW int) string {
	ts := ev.Timestamp.Local().Format("15:04:05")
	parts := []string{ts, fmt.Sprintf("%-15s", ev.Event)}
	if ev.Label != "" {
		parts = append(parts, ev.Label)
	} else if ev.SessionID != "" {
		parts = append(parts, ev.SessionID)
	}
	if ev.Provider != "" && ev.Profile != "" {
		parts = append(parts, ev.Provider+":"+ev.Profile)
	}
	if ev.Decision != "" {
		parts = append(parts, ev.Decision)
	}
	if ev.TTL != "" {
		parts = append(parts, "ttl="+ev.TTL)
	}
	if ev.Reason != "" {
		parts = append(parts, ev.Reason)
	}
	if ev.Error != "" {
		parts = append(parts, "err="+ev.Error)
	}

	raw := truncate(strings.Join(parts, "  "), maxW)
	switch {
	case ev.Decision == "deny" || ev.Decision == "error" || ev.Error != "":
		return m.styles.deny.Render(raw)
	case ev.Decision == "ask" || ev.Event == "ask_created" || ev.Event == "session_paused":
		return m.styles.ask.Render(raw)
	case ev.Decision == "allow" || ev.Event == "cred_issued":
		return m.styles.allow.Render(raw)
	default:
		return m.styles.muted.Render(raw)
	}
}

func (m *Model) renderFooter() string {
	keys := []string{
		"tab: pane",
		"↑/↓: select",
		"space: toggle",
		"m: allow/ask/deny",
		"p: pause",
		"x: revoke",
		"a/1/o/d: ask",
		"r: refresh",
		"q: quit",
	}
	return m.styles.footer.Render(strings.Join(keys, "  •  "))
}

func truncate(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	if maxLen <= 1 {
		return string(r[:maxLen])
	}
	return string(r[:maxLen-1]) + "…"
}
