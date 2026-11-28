// SPDX-License-Identifier: BUSL-1.1

package totp

import (
	"fmt"
	"sync"
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/credstore"
)

// enrolmentTTL bounds how long a staged secret waits for its first code.
const enrolmentTTL = 10 * time.Minute

// Store is the part of *credstore.Store this package needs.
type Store interface {
	Account() (credstore.Account, error)
	Update(fn func(*credstore.Account) error) error
}

// Enrolment is what the UI shows while a secret is being enrolled.
type Enrolment struct {
	// Secret is the base32 secret for manual entry.
	Secret string
	// URI is the otpauth:// payload for the QR code.
	URI string
}

// Authenticator enrols, verifies and removes the account's TOTP secret. Create
// it with [New]; it is safe for concurrent use.
type Authenticator struct {
	store  Store
	issuer string
	now    func() time.Time

	mu       sync.Mutex
	staged   string
	stagedAt time.Time
	lastStep uint64
}

// New returns an authenticator over store. issuer names the product in
// authenticator apps. now is the clock; time.Now when nil.
func New(store Store, issuer string, now func() time.Time) *Authenticator {
	if now == nil {
		now = time.Now
	}
	return &Authenticator{store: store, issuer: issuer, now: now}
}

// Enabled reports whether the account has a TOTP secret.
func (a *Authenticator) Enabled() (bool, error) {
	acct, err := a.store.Account()
	if err != nil {
		return false, fmt.Errorf("totp: %w", err)
	}
	return acct.TOTPSecret != "", nil
}

// BeginEnrolment stages a new secret in memory and returns what the UI needs.
// Nothing is stored until [Authenticator.ConfirmEnrolment] sees a valid code,
// so an abandoned enrolment leaves nothing behind. Beginning again replaces
// the staged secret.
func (a *Authenticator) BeginEnrolment() (Enrolment, error) {
	acct, err := a.store.Account()
	if err != nil {
		return Enrolment{}, fmt.Errorf("totp: %w", err)
	}
	if acct.TOTPSecret != "" {
		return Enrolment{}, ErrAlreadyEnrolled
	}
	secret, err := NewSecret()
	if err != nil {
		return Enrolment{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.staged, a.stagedAt = secret, a.now()
	return Enrolment{Secret: secret, URI: ProvisioningURI(a.issuer, acct.Username, secret)}, nil
}

// ConfirmEnrolment stores the staged secret if code is valid for it. The code
// that confirms is spent, like any other.
func (a *Authenticator) ConfirmEnrolment(code string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.staged == "" || a.now().Sub(a.stagedAt) > enrolmentTTL {
		a.staged = ""
		return ErrNoEnrolment
	}
	step, ok := verify(a.staged, code, a.now())
	if !ok {
		return ErrInvalidCode
	}
	staged := a.staged
	err := a.store.Update(func(acct *credstore.Account) error {
		if acct.TOTPSecret != "" {
			return ErrAlreadyEnrolled
		}
		acct.TOTPSecret = staged
		return nil
	})
	if err != nil {
		return err
	}
	a.staged, a.lastStep = "", step
	return nil
}

// Verify checks a code against the stored secret. A code from a step already
// used, or an earlier one, is refused.
func (a *Authenticator) Verify(code string) error {
	acct, err := a.store.Account()
	if err != nil {
		return fmt.Errorf("totp: %w", err)
	}
	if acct.TOTPSecret == "" {
		return ErrNotEnrolled
	}
	step, ok := verify(acct.TOTPSecret, code, a.now())
	a.mu.Lock()
	defer a.mu.Unlock()
	if !ok || step <= a.lastStep {
		return ErrInvalidCode
	}
	a.lastStep = step
	return nil
}

// Disable removes the stored secret. The product must have re-proved the
// password (and a code) first; this package does not know who is asking.
func (a *Authenticator) Disable() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	err := a.store.Update(func(acct *credstore.Account) error {
		acct.TOTPSecret = ""
		return nil
	})
	if err != nil {
		return err
	}
	a.lastStep = 0
	return nil
}
