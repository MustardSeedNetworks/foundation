// SPDX-License-Identifier: BUSL-1.1

package totp

import (
	"crypto/sha256"
	"sync"
	"time"
)

// Verifier checks codes for any number of accounts whose secrets the product
// keeps, and remembers per secret the last step a code was accepted from, so
// a code is good once. Create it with [NewVerifier]; it is safe for concurrent
// use.
//
// The memory is keyed by the secret, which is random and belongs to one
// account's enrolment, rather than by a name the caller passes: two spellings
// of one username cannot each spend a code, and a new secret for an account
// (re-enrolment, recovery) starts with nothing spent without the product
// clearing anything. An entry is made only for a valid code, so guessing codes
// cannot grow it, and it is dropped once the window has passed its step.
type Verifier struct {
	now func() time.Time

	mu   sync.Mutex
	last map[[sha256.Size]byte]uint64
	// floor is the highest step the window has left behind. A code from it or
	// earlier is refused, so a clock that steps back cannot reopen a step
	// whose entry was dropped.
	floor uint64
}

// NewVerifier returns an empty verifier. now is the clock; time.Now when nil.
func NewVerifier(now func() time.Time) *Verifier {
	if now == nil {
		now = time.Now
	}
	return &Verifier{now: now, last: make(map[[sha256.Size]byte]uint64)}
}

// Verify checks code against secret. A code from a step already accepted for
// this secret, or an earlier one, is refused with [ErrInvalidCode], like a
// wrong one. Other secrets' codes never affect it. An empty secret is
// [ErrNotEnrolled]: it would otherwise be an empty HMAC key whose codes anyone
// can compute.
func (v *Verifier) Verify(secret, code string) error {
	if secret == "" {
		return ErrNotEnrolled
	}
	now := v.now()
	step, ok := verify(secret, code, now)
	if !ok {
		return ErrInvalidCode
	}
	key := sha256.Sum256([]byte(secret))

	v.mu.Lock()
	defer v.mu.Unlock()
	v.advanceLocked(now)
	if last, seen := v.last[key]; step <= v.floor || (seen && step <= last) {
		return ErrInvalidCode
	}
	v.last[key] = step
	return nil
}

// advanceLocked raises the floor to the last step no code verifiable now can
// come from, and drops the entries at or below it, which the floor now
// covers.
func (v *Verifier) advanceLocked(now time.Time) {
	unix := now.Unix()
	if unix < 0 {
		return
	}
	current := uint64(unix) / uint64(period.Seconds())
	if current <= skew || current-skew-1 <= v.floor {
		return
	}
	v.floor = current - skew - 1
	for key, last := range v.last {
		if last <= v.floor {
			delete(v.last, key)
		}
	}
}
