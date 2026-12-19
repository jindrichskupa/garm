package session

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

const stateSchemaVersion = 1

type persistedState struct {
	Version  int                `json:"version"`
	Sessions []persistedSession `json:"sessions"`
}

type persistedSession struct {
	Session   *Session `json:"session"`
	TokenHash string   `json:"token_hash"` // SHA-256 hex digest only; plaintext tokens are never stored.
}

// SetStateFile enables atomic session state persistence at path, loads any existing
// sessions (preserving token hashes and grants across daemon restarts), and immediately
// reaps sessions whose registered PID has exited.
func (m *Manager) SetStateFile(path string) (int, error) {
	m.mu.Lock()
	m.stateFile = path
	m.mu.Unlock()

	if path == "" {
		return 0, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("read state file %s: %w", path, err)
	}

	var st persistedState
	if err := json.Unmarshal(data, &st); err != nil {
		return 0, fmt.Errorf("parse state file %s: %w", path, err)
	}

	restored := 0
	m.mu.Lock()
	for _, ps := range st.Sessions {
		if ps.Session == nil || ps.Session.ID == "" || ps.TokenHash == "" {
			continue
		}
		rawHash, err := hex.DecodeString(ps.TokenHash)
		if err != nil || len(rawHash) != 32 {
			continue
		}
		var hash [32]byte
		copy(hash[:], rawHash)

		s := ps.Session.Clone()
		s.CreatedAt = s.CreatedAt.UTC().Round(0)
		if !s.LastUsedAt.IsZero() {
			s.LastUsedAt = s.LastUsedAt.UTC().Round(0)
		}
		for _, g := range s.Grants {
			g.GrantedAt = g.GrantedAt.UTC().Round(0)
			if !g.ExpiresAt.IsZero() {
				g.ExpiresAt = g.ExpiresAt.UTC().Round(0)
			}
		}
		s.tokenHash = hash
		m.sessions[s.ID] = s
		m.byToken[hash] = s.ID
		restored++
	}
	m.mu.Unlock()

	// Prune sessions whose process exited while garmd was down.
	reaped := m.ReapDeadPIDs()
	alive := restored - reaped
	if alive < 0 {
		alive = 0
	}
	return alive, nil
}

// persistState atomically writes current session metadata and SHA-256 token hashes to stateFile.
func (m *Manager) persistState() {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()

	m.mu.RLock()
	path := m.stateFile
	if path == "" {
		m.mu.RUnlock()
		return
	}
	items := make([]persistedSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		items = append(items, persistedSession{
			Session:   s.Clone(),
			TokenHash: hex.EncodeToString(s.tokenHash[:]),
		})
	}
	m.mu.RUnlock()

	sort.Slice(items, func(i, j int) bool {
		return items[i].Session.CreatedAt.Before(items[j].Session.CreatedAt)
	})

	payload, err := json.MarshalIndent(persistedState{
		Version:  stateSchemaVersion,
		Sessions: items,
	}, "", "  ")
	if err != nil {
		return
	}
	payload = append(payload, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}

	tmp, err := os.CreateTemp(dir, ".garm-state-*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
	}
}
