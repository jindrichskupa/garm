package session

import (
	"context"
	"errors"
	"syscall"
	"time"
)

// ReapDeadPIDs removes any session whose registered PID is no longer alive.
func (m *Manager) ReapDeadPIDs() int {
	m.mu.RLock()
	type candidate struct {
		id  string
		pid int
	}
	var cands []candidate
	for _, s := range m.sessions {
		if s.PID > 0 {
			cands = append(cands, candidate{id: s.ID, pid: s.PID})
		}
	}
	aliveFn := m.pidAlive
	m.mu.RUnlock()

	reaped := 0
	for _, c := range cands {
		if !aliveFn(c.pid) {
			if _, err := m.Delete(c.id, "pid exited"); err == nil {
				reaped++
			}
		}
	}
	return reaped
}

// StartReaper launches a background loop that periodically reaps sessions whose PID has exited.
func (m *Manager) StartReaper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultReapInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.ReapDeadPIDs()
			}
		}
	}()
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return true
	}
	err := syscall.Kill(pid, 0)
	if err == nil {
		return true
	}
	// EPERM means the process exists under another user.
	return errors.Is(err, syscall.EPERM)
}
