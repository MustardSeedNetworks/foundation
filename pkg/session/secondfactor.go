// SPDX-License-Identifier: BUSL-1.1

package session

import "time"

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
// spending it, so a passkey challenge can name the account before the
// assertion arrives. It is a read only: a second factor is checked through
// [Manager.FinishSecondFactor], never between PendingUser and a later call,
// or concurrent requests on one token would each get a guess.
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

// FinishSecondFactor redeems a pending token. It claims the token under the
// lock before anything else, so of any number of concurrent requests on one
// token exactly one reaches verify; the others get [ErrInvalidToken]. verify
// checks the second factor of the account the token was minted for (the
// caller never names the account). One correct password therefore buys one
// guess: the token is spent whatever verify answers, and verify's error is
// returned unchanged. On success the session opens, provided the account
// epoch has not moved on while verify ran.
func (m *Manager) FinishSecondFactor(token string, verify func(username string) error) (Tokens, error) {
	p, err := m.claimPending(token)
	if err != nil {
		return Tokens{}, err
	}
	if err := verify(p.username); err != nil {
		return Tokens{}, err
	}
	epoch := m.cfg.Epoch()
	m.mu.Lock()
	defer m.mu.Unlock()
	if epoch == 0 || epoch != p.epoch {
		return Tokens{}, ErrInvalidToken
	}
	return m.startLocked(p.username, epoch, m.now())
}

// claimPending removes a live pending entry and returns it.
func (m *Manager) claimPending(token string) (*pending, error) {
	epoch := m.cfg.Epoch()
	hash := hashToken(token)
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.livePendingLocked(hash, epoch)
	if err != nil {
		return nil, err
	}
	delete(m.pending, hash)
	return p, nil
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
