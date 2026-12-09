// SPDX-License-Identifier: BUSL-1.1

package session

// MaxSessions and ReuseGrace expose the bounds the tests drive.
const (
	MaxSessions = maxSessions
	ReuseGrace  = reuseGrace
	MaxPending  = maxPending
	MaxLocal    = maxLocal
)

// PendingEntries is how many pending second-factor tokens the manager holds.
func (m *Manager) PendingEntries() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pending)
}

// RefreshEntries is how many refresh-token hashes the manager retains.
func (m *Manager) RefreshEntries() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.refresh)
}
