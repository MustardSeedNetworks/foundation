// SPDX-License-Identifier: BUSL-1.1

package totp

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
)

const verifierStep = 1000

func codeAt(t *testing.T, secret string, step uint64) string {
	t.Helper()
	code, err := hotp.GenerateCodeCustom(secret, step, hotp.ValidateOpts{
		Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func newSecret(t *testing.T) string {
	t.Helper()
	s, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// try is one Verify call: the code secret shows at step, presented while the
// verifier's clock reads now.
type try struct {
	secret int // index into the test's secrets, one per account
	step   uint64
	now    uint64
	ok     bool
}

func TestVerifier(t *testing.T) {
	t.Parallel()
	const s = verifierStep
	tests := []struct {
		name  string
		tries []try
	}{
		{"a code is good once", []try{
			{0, s, s, true},
			{0, s, s, false},
		}},
		{"an earlier step is refused after a later one", []try{
			{0, s + 1, s, true},
			{0, s, s, false},
			{0, s - 1, s, false},
		}},
		{"a later step is accepted after an earlier one", []try{
			{0, s - 1, s, true},
			{0, s, s, true},
			{0, s + 1, s, true},
		}},
		{"the window is one step either side", []try{
			{0, s - 2, s, false},
			{0, s + 2, s, false},
			{0, s - 1, s, true},
			{1, s + 1, s, true},
		}},
		{"one account's spent step leaves another's alone (and a new secret starts clean)", []try{
			{0, s, s, true},
			{1, s, s, true},
			{1, s, s, false},
			{0, s, s, false},
		}},
		{"another account cannot spend alice's code", []try{
			{1, s, s, true},
			{0, s, s, true},
		}},
		{"a clock stepping back does not reopen a spent step", []try{
			{0, s, s, true},
			{1, s + 3, s + 3, true}, // the window leaves step s behind
			{0, s, s, false},
			{0, s - 1, s, false},
		}},
		{"the step stays spent as the clock moves through the window", []try{
			{0, s + 1, s, true},
			{0, s + 1, s + 1, false},
			{0, s + 1, s + 2, false},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			secrets := []string{newSecret(t), newSecret(t)}
			var now atomic.Uint64
			v := NewVerifier(func() time.Time { return at(now.Load()) })
			for i, tr := range tt.tries {
				now.Store(tr.now)
				err := v.Verify(secrets[tr.secret], codeAt(t, secrets[tr.secret], tr.step))
				if (err == nil) != tr.ok || (err != nil && !errors.Is(err, ErrInvalidCode)) {
					t.Fatalf("try %d (%+v): %v", i, tr, err)
				}
			}
		})
	}
}

func TestVerifier_RefusesTheWrongSecretsCode(t *testing.T) {
	t.Parallel()
	alice, bob := newSecret(t), newSecret(t)
	v := NewVerifier(func() time.Time { return at(verifierStep) })
	if err := v.Verify(alice, codeAt(t, bob, verifierStep)); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("bob's code passed for alice: %v", err)
	}
	if len(v.last) != 0 {
		t.Fatal("a wrong code was remembered")
	}
}

func TestVerifier_RefusesAnEmptySecret(t *testing.T) {
	t.Parallel()
	v := NewVerifier(func() time.Time { return at(verifierStep) })
	if err := v.Verify("", codeAt(t, "", verifierStep)); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("Verify with no secret = %v, want ErrNotEnrolled", err)
	}
}

func TestVerifier_RefusesMalformedCodes(t *testing.T) {
	t.Parallel()
	secret := newSecret(t)
	v := NewVerifier(func() time.Time { return at(verifierStep) })
	for _, code := range []string{"", "12345", "1234567", "abcdef"} {
		if err := v.Verify(secret, code); !errors.Is(err, ErrInvalidCode) {
			t.Errorf("code %q: %v", code, err)
		}
	}
}

// TestVerifier_ForgetsStepsTheWindowHasPassed: memory holds only steps that
// can still refuse a code.
func TestVerifier_ForgetsStepsTheWindowHasPassed(t *testing.T) {
	t.Parallel()
	secret, other := newSecret(t), newSecret(t)
	var now atomic.Uint64
	now.Store(verifierStep)
	v := NewVerifier(func() time.Time { return at(now.Load()) })
	if err := v.Verify(secret, codeAt(t, secret, verifierStep)); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		now  uint64
		want int
	}{
		{verifierStep + skew, 2},     // alice's step can still collide
		{verifierStep + skew + 1, 1}, // it cannot any more
	} {
		now.Store(tt.now)
		if err := v.Verify(other, codeAt(t, other, tt.now)); err != nil {
			t.Fatal(err)
		}
		if got := len(v.last); got != tt.want {
			t.Errorf("at step %d: %d entries, want %d", tt.now, got, tt.want)
		}
	}
}

// TestVerifier_ConcurrentReplayHasOneWinnerPerAccount: of many requests
// presenting one account's code at once, exactly one passes, whatever other
// accounts do meanwhile.
func TestVerifier_ConcurrentReplayHasOneWinnerPerAccount(t *testing.T) {
	t.Parallel()
	accounts := []string{"alice", "bob", "carol"}
	secrets := make(map[string]string, len(accounts))
	for _, a := range accounts {
		secrets[a] = newSecret(t)
	}
	v := NewVerifier(func() time.Time { return at(verifierStep) })
	var mu sync.Mutex
	wins := make(map[string]int)
	var wg sync.WaitGroup
	for range 16 {
		for _, a := range accounts {
			code := codeAt(t, secrets[a], verifierStep)
			wg.Go(func() {
				if v.Verify(secrets[a], code) == nil {
					mu.Lock()
					wins[a]++
					mu.Unlock()
				}
			})
		}
	}
	wg.Wait()
	for _, a := range accounts {
		if wins[a] != 1 {
			t.Errorf("%s: %d winners, want 1", a, wins[a])
		}
	}
}
