// SPDX-License-Identifier: BUSL-1.1

package session

// MaxSessions and ReuseGrace expose the bounds the tests drive.
const (
	MaxSessions = maxSessions
	ReuseGrace  = reuseGrace
)

// RefreshEntries is how many refresh-token hashes the manager retains.
func (m *Manager) RefreshEntries() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.refresh)
}
