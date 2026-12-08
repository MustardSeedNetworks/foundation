// SPDX-License-Identifier: BUSL-1.1

// Package lockout is the login guard shared by single-account products: an
// account lockout and a cap on concurrent password hashes, in front of every
// password or second-factor check. It is mechanism only. The failure limit,
// lock duration and hashing caps are passed in by the product, and the
// product decides what each [Error] looks like on the wire (the design calls
// for the same answer for a locked account, an unknown name and a wrong
// password; only the audit trail tells them apart).
//
// State is in memory. A restart resets the counters, which gives an attacker
// the failure limit again per restart, and restarting needs local control of
// the machine (ADR 0005).
//
// The design is the one reviewed in stem#2160:
//
//   - the hashing caps apply before any username is examined, so their answer
//     is the same for a real name and an invented one;
//   - only the real, claimed account takes a lockout slot, so a flood of
//     invented names can neither lock the administrator out nor grow state;
//   - slots are charged before the slow hash runs, so a burst of parallel
//     guesses cannot all pass before the first failure is recorded;
//   - a refused attempt still verifies against a dummy hash, so a locked
//     account costs what an unknown name or a wrong password costs.
package lockout

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/password"
)

var (
	// ErrInvalidCredentials: the name or the password was wrong. The two are
	// not told apart.
	ErrInvalidCredentials = errors.New("invalid credentials")
	// ErrLocked: the account is locked after repeated failures. The product
	// answers it exactly like [ErrInvalidCredentials].
	ErrLocked = errors.New("account locked after repeated failed logins")
	// ErrBusy: no hashing slot was free. The product answers 429 with
	// Retry-After.
	ErrBusy = errors.New("too many concurrent login attempts")
)

// Config holds the limits. Every limit is required: the guard has no defaults,
// so a product cannot pick up a limit it never read.
type Config struct {
	// MaxFailures consecutive failures lock the account.
	MaxFailures int
	// LockDuration is how long a locked account refuses password logins.
	LockDuration time.Duration
	// MaxVerifiesPerClient is the concurrent hashes one client address may
	// hold; over it a request is refused at once.
	MaxVerifiesPerClient int
	// MaxConcurrentVerifies is the global backstop, sized for memory: each
	// hash is 64 MiB, so 8 is 512 MiB resident worst case. A request over it
	// waits up to VerifyWait for a slot, then is refused.
	MaxConcurrentVerifies int
	// VerifyWait bounds that wait.
	VerifyWait time.Duration

	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// Verify checks a password against a stored hash; password.Verify when nil.
	Verify func(hash, plaintext string) (bool, error)
}

func (c Config) validate() error {
	switch {
	case c.MaxFailures < 1:
		return errors.New("lockout: MaxFailures must be at least 1")
	case c.LockDuration <= 0:
		return errors.New("lockout: LockDuration must be positive")
	case c.MaxVerifiesPerClient < 1:
		return errors.New("lockout: MaxVerifiesPerClient must be at least 1")
	case c.MaxConcurrentVerifies < 1:
		return errors.New("lockout: MaxConcurrentVerifies must be at least 1")
	case c.VerifyWait <= 0:
		return errors.New("lockout: VerifyWait must be positive")
	}
	return nil
}

// Guard protects the one account of a product. Create it with [New]; it is
// safe for concurrent use.
type Guard struct {
	maxFailures int
	lockFor     time.Duration
	now         func() time.Time
	verify      func(hash, plaintext string) (bool, error)
	gate        *verifyGate
	dummyHash   func() string

	mu       sync.Mutex
	failures int
	until    time.Time
	// inflight counts attempts that passed the gate and have not reported
	// yet. They are charged against the limit up front: the check itself is
	// slow, so counting only finished failures would let a burst of parallel
	// requests all pass before the first one is recorded.
	inflight int
}

// New returns a guard with the given limits.
func New(cfg Config) (*Guard, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	g := &Guard{
		maxFailures: cfg.MaxFailures,
		lockFor:     cfg.LockDuration,
		now:         cfg.Now,
		verify:      cfg.Verify,
		gate:        newVerifyGate(cfg.MaxVerifiesPerClient, cfg.MaxConcurrentVerifies, cfg.VerifyWait),
		dummyHash:   sync.OnceValue(newDummyHash),
	}
	if g.now == nil {
		g.now = time.Now
	}
	if g.verify == nil {
		g.verify = password.Verify
	}
	return g, nil
}

// newDummyHash hashes a throwaway password at the production cost.
func newDummyHash() string {
	var raw [16]byte
	// crypto/rand does not return an error on supported platforms (Go 1.24+).
	_, _ = rand.Read(raw[:])
	hash, err := password.Hash(hex.EncodeToString(raw[:]))
	if err != nil {
		panic(fmt.Sprintf("lockout: hash dummy password: %v", err))
	}
	return hash
}

// CheckPassword is the one password check behind every login path. client
// identifies the caller the way the product's per-address rate limiter does.
// hash is the stored hash of the account, empty while it is unclaimed, and
// isAccount reports whether the submitted username named that account.
//
// It returns nil for a match, [ErrBusy] when no hashing slot was free,
// [ErrLocked] while the account is locked, and [ErrInvalidCredentials]
// otherwise. A wrong password for the real account counts toward the lock; a
// wrong username does not. An unclaimed account has nothing to guess, so it
// never locks. A correct password does not clear the failure count: when a
// second factor follows, the login is not complete, and clearing here would
// let a caller who knows the password guess codes without limit. Call
// [Guard.Reset] when the login completes.
func (g *Guard) CheckPassword(ctx context.Context, client string, isAccount bool, hash, plaintext string) error {
	releaseSlot, err := g.gate.acquire(ctx, client)
	if err != nil {
		return err
	}
	defer releaseSlot()

	counted := isAccount && hash != ""
	release := func(bool) {}
	if counted {
		var ok bool
		if release, ok = g.BeginAttempt(); !ok {
			_, _ = g.verify(g.dummyHash(), plaintext)
			return ErrLocked
		}
	}

	matched, err := g.verify(hash, plaintext)
	if err != nil || !isAccount || !matched {
		release(false)
		return ErrInvalidCredentials
	}
	release(true)
	return nil
}

// Hash runs fn, which derives a password hash outside a login (first-run
// setup, recovery, a password change), under the same per-client and global
// hashing caps as [Guard.CheckPassword]. Those paths are reachable before
// anyone is signed in, so without the caps an unauthenticated caller could
// start any number of 64 MiB derivations. It returns [ErrBusy], without
// calling fn, when no slot is free. It never counts toward the lock.
func (g *Guard) Hash(ctx context.Context, client string, fn func() error) error {
	release, err := g.gate.acquire(ctx, client)
	if err != nil {
		return err
	}
	defer release()
	return fn()
}

// Locked reports whether password logins are currently refused.
func (g *Guard) Locked() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.now().Before(g.until)
}

// BeginAttempt is the single gate in front of a check that [Guard.CheckPassword]
// does not cover, such as a second-factor code. It refuses while the account
// is locked, or when the failures already counted plus the attempts still
// running could reach the limit; otherwise it reserves a slot. The caller
// must call release exactly once. release(false) records a failure;
// release(true) only frees the slot.
func (g *Guard) BeginAttempt() (release func(success bool), ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if !g.until.IsZero() && !now.Before(g.until) {
		// The lock has run out. One strike is left, so the first failure
		// after it re-locks at once.
		g.until = time.Time{}
		g.failures = g.maxFailures - 1
	}
	if now.Before(g.until) || g.failures+g.inflight >= g.maxFailures {
		return nil, false
	}
	g.inflight++
	var once sync.Once
	return func(success bool) {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.inflight--
			if !success {
				g.recordFailureLocked()
			}
		})
	}, true
}

// RecordFailure counts one failed login and reports whether the account is
// now locked.
func (g *Guard) RecordFailure() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.recordFailureLocked()
}

func (g *Guard) recordFailureLocked() bool {
	g.failures++
	if g.failures >= g.maxFailures {
		g.until = g.now().Add(g.lockFor)
	}
	return g.now().Before(g.until)
}

// Reset clears the count and any lock. Call it when a login completes, and
// when a password is set through setup or recovery, which already proved
// control of the host.
func (g *Guard) Reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.failures = 0
	g.until = time.Time{}
}
