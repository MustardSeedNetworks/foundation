// SPDX-License-Identifier: BUSL-1.1

package session

import (
	"crypto/sha256"
	"crypto/subtle"
	"time"
)

const (
	// PendingTTL is how long a correct password waits for its second factor.
	// A constant, like [AccessTTL]: the token proves only the password stage.
	PendingTTL = 5 * time.Minute

	// maxPending bounds memory. Minting one needs the account's password, so
	// the bound is against a stuck client, not a flood; past it the oldest is
	// dropped.
	maxPending = 64
)

// Pending is the token a password stage hands back when a second factor is
// enrolled. It is opaque, not a JWT: [Manager.Authenticate] and
// [Manager.Refresh] cannot accept it, and only the second-factor step knows
// it.
type Pending struct {
	Token   string
	Expires time.Time
}

type pending struct {
	username string
	epoch    uint64
	created  time.Time
	expires  time.Time
}

// BeginSecondFactor records that username passed the password stage and
// returns the token the second-factor step redeems. It opens no session.
func (m *Manager) BeginSecondFactor(username string) (Pending, error) {
	epoch := m.cfg.Epoch()
	if epoch == 0 {
		return Pending{}, ErrNoEpoch
	}
	token, err := randomText(pendingBytes)
	if err != nil {
		return Pending{}, err
	}
	now := m.now()
	p := &pending{username: username, epoch: epoch, created: now, expires: now.Add(PendingTTL)}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepPendingLocked(now)
	if len(m.pending) >= maxPending {
		m.dropOldestPendingLocked()
	}
	m.pending[hashToken(token)] = p
	return Pending{Token: token, Expires: p.expires}, nil
}

// PendingUser returns the account a pending token was minted for, without
// spending it, so the second-factor step knows whose factor to check (a
// passkey challenge needs the account before the assertion arrives).
func (m *Manager) PendingUser(token string) (string, error) {
	epoch := m.cfg.Epoch()
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.livePendingLocked(hashToken(token), epoch)
	if err != nil {
		return "", err
	}
	return p.username, nil
}

// SpendPending ends a pending token. The second-factor step calls it on a
// wrong code, so one correct password buys one guess at the second factor,
// not a window of guesses. Unknown tokens are ignored.
func (m *Manager) SpendPending(token string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.pending, hashToken(token))
}

// FinishSecondFactor spends a pending token and opens the session, after the
// caller verified the second factor of username. The token works once,
// whatever the outcome, and only for the account it was minted for, under
// the account epoch it was minted in.
func (m *Manager) FinishSecondFactor(token, username string) (Tokens, error) {
	epoch := m.cfg.Epoch()
	hash := hashToken(token)

	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.livePendingLocked(hash, epoch)
	delete(m.pending, hash)
	if err != nil {
		return Tokens{}, err
	}
	want, got := sha256.Sum256([]byte(p.username)), sha256.Sum256([]byte(username))
	if subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
		return Tokens{}, ErrInvalidToken
	}
	return m.startLocked(p.username, epoch, m.now())
}

// livePendingLocked is the pending state behind hash while it is unexpired
// and the account epoch it was minted in is still current. An expired or
// superseded entry is removed.
func (m *Manager) livePendingLocked(hash string, epoch uint64) (*pending, error) {
	p := m.pending[hash]
	if p == nil {
		return nil, ErrInvalidToken
	}
	if !m.now().Before(p.expires) || epoch == 0 || epoch != p.epoch {
		delete(m.pending, hash)
		return nil, ErrInvalidToken
	}
	return p, nil
}

func (m *Manager) sweepPendingLocked(now time.Time) {
	for hash, p := range m.pending {
		if !now.Before(p.expires) {
			delete(m.pending, hash)
		}
	}
}

func (m *Manager) dropOldestPendingLocked() {
	var oldest string
	var created time.Time
	for hash, p := range m.pending {
		if oldest == "" || p.created.Before(created) {
			oldest, created = hash, p.created
		}
	}
	delete(m.pending, oldest)
}
