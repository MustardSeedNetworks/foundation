// SPDX-License-Identifier: BUSL-1.1

package stepup

// Outstanding is the number of grants the store holds.
func (s *Store) Outstanding() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.grants)
}
