package session

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// SetAuditFile enables append-only JSONL audit logging at path and loads the most recent
// entries (up to auditCap) back into memory so `garm logs` and `garm ui` preserve history
// across daemon restarts.
func (m *Manager) SetAuditFile(path string) (int, error) {
	m.auditMu.Lock()
	defer m.auditMu.Unlock()

	m.mu.Lock()
	m.auditFile = path
	capLimit := m.auditCap
	m.mu.Unlock()

	if path == "" {
		return 0, nil
	}

	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("open audit file %s: %w", path, err)
	}
	defer f.Close()

	var loaded []AuditEvent
	var maxID uint64
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if ev.ID > maxID {
			maxID = ev.ID
		}
		loaded = append(loaded, ev)
		if capLimit > 0 && len(loaded) > capLimit {
			loaded = loaded[len(loaded)-capLimit:]
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("read audit file %s: %w", path, err)
	}

	m.mu.Lock()
	if len(loaded) > 0 {
		m.audit = make([]AuditEvent, len(loaded))
		copy(m.audit, loaded)
		if maxID > m.nextSeq {
			m.nextSeq = maxID
		}
	}
	m.mu.Unlock()
	return len(loaded), nil
}

// persistAudit appends ev as one JSON line to auditFile (0600).
func (m *Manager) persistAudit(ev AuditEvent) {
	m.mu.RLock()
	path := m.auditFile
	m.mu.RUnlock()
	if path == "" {
		return
	}

	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')

	m.auditMu.Lock()
	defer m.auditMu.Unlock()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(line)
	_ = f.Close()
}
