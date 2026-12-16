// SPDX-License-Identifier: BUSL-1.1

package totp

import (
	"crypto/sha256"
	"sync"
	"time"
)

// Verifier checks codes for any number of accounts whose secrets the product
// keeps, and remembers per account the last step a code was accepted from, so
// a code is good once. Create it with [NewVerifier]; it is safe for concurrent
// use.
//
// The memory is keyed by the account and its secret together: a new secret
// for an account (re-enrolment, recovery) starts with nothing spent, and no
// product has to remember to clear it. An entry is made only for a valid code,
// so guessing names or codes cannot grow it, and an entry is dropped once the
// window has passed its step, when it can no longer refuse anything.
type Verifier struct {
	now func() time.Time

	mu   sync.Mutex
	last map[replayKey]uint64
}

type replayKey struct {
	account string
	secret  [sha256.Size]byte
}

// NewVerifier returns an empty verifier. now is the clock; time.Now when nil.
func NewVerifier(now func() time.Time) *Verifier {
	if now == nil {
		now = time.Now
	}
	return &Verifier{now: now, last: make(map[replayKey]uint64)}
}

// Verify checks code against account's secret. A code from a step already
// accepted for this account and secret, or an earlier one, is refused with
// [ErrInvalidCode], like a wrong one. Other accounts' codes never affect it.
func (v *Verifier) Verify(account, secret, code string) error {
	now := v.now()
	step, ok := verify(secret, code, now)
	if !ok {
		return ErrInvalidCode
	}
	key := replayKey{account: account, secret: sha256.Sum256([]byte(secret))}

	v.mu.Lock()
	defer v.mu.Unlock()
	v.pruneLocked(now)
	if last, seen := v.last[key]; seen && step <= last {
		return ErrInvalidCode
	}
	v.last[key] = step
	return nil
}

// pruneLocked drops entries no code verifiable now could collide with: every
// such code comes from a step of at least now-skew.
func (v *Verifier) pruneLocked(now time.Time) {
	unix := now.Unix()
	if unix < 0 {
		return
	}
	current := uint64(unix) / uint64(period.Seconds())
	for key, last := range v.last {
		if last+skew < current {
			delete(v.last, key)
		}
	}
}
