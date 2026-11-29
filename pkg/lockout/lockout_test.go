// SPDX-License-Identifier: BUSL-1.1

package lockout_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/lockout"
	"github.com/MustardSeedNetworks/foundation/pkg/password"
)

const (
	correctGuess = "kettle-orbit-granite-velvet-42"
	wrongGuess   = "wrong-password-entirely"
	maxFailures  = 5
	lockFor      = 15 * time.Minute
	globalCap    = 8
	clientCap    = 2
)

func TestMain(m *testing.M) {
	password.UseTestCost()
	os.Exit(m.Run())
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// fixture is a guard for an account whose password is correctGuess.
type fixture struct {
	guard *lockout.Guard
	clock *fakeClock
	hash  string
}

func newFixture(t *testing.T, mutate func(*lockout.Config)) *fixture {
	t.Helper()
	hash, err := password.Hash(correctGuess)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	cfg := lockout.Config{
		MaxFailures:           maxFailures,
		LockDuration:          lockFor,
		MaxVerifiesPerClient:  clientCap,
		MaxConcurrentVerifies: globalCap,
		VerifyWait:            time.Second,
		Now:                   clock.Now,
		Verify:                nil,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	guard, err := lockout.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &fixture{guard: guard, clock: clock, hash: hash}
}

// login is one password attempt from a client that is never capped.
func (f *fixture) login(name string, plaintext string) error {
	return f.guard.CheckPassword(context.Background(), "client-"+name, name == "admin", f.hash, plaintext)
}

func (f *fixture) fail(t *testing.T, name string, n int) {
	t.Helper()
	for range n {
		if err := f.login(name, wrongGuess); !errors.Is(err, lockout.ErrInvalidCredentials) {
			t.Fatalf("wrong password: got %v, want ErrInvalidCredentials", err)
		}
	}
}

func TestNew_RejectsUnusableLimits(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*lockout.Config)
	}{
		{"no failure limit", func(c *lockout.Config) { c.MaxFailures = 0 }},
		{"no lock duration", func(c *lockout.Config) { c.LockDuration = 0 }},
		{"no per-client cap", func(c *lockout.Config) { c.MaxVerifiesPerClient = 0 }},
		{"no global cap", func(c *lockout.Config) { c.MaxConcurrentVerifies = 0 }},
		{"no wait", func(c *lockout.Config) { c.VerifyWait = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := lockout.Config{
				MaxFailures: 1, LockDuration: time.Minute, MaxVerifiesPerClient: 1,
				MaxConcurrentVerifies: 1, VerifyWait: time.Second, Now: nil, Verify: nil,
			}
			tt.mutate(&cfg)
			if _, err := lockout.New(cfg); err == nil {
				t.Fatal("New accepted an unusable limit")
			}
		})
	}
}

func TestLocksAfterMaxFailuresThenRefusesCorrectPassword(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)

	f.fail(t, "admin", maxFailures-1)
	if f.guard.Locked() {
		t.Fatal("locked before the failure threshold")
	}
	if err := f.login("admin", correctGuess); err != nil {
		t.Fatalf("correct password before the threshold: %v", err)
	}

	f.fail(t, "admin", 1)
	if !f.guard.Locked() {
		t.Fatal("not locked after the threshold")
	}
	if err := f.login("admin", correctGuess); !errors.Is(err, lockout.ErrLocked) {
		t.Fatalf("correct password while locked: got %v, want ErrLocked", err)
	}
}

func TestLockExpiresAfterDurationAndRelocksOnNextFailure(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.fail(t, "admin", maxFailures)

	f.clock.Advance(lockFor - time.Second)
	if !f.guard.Locked() {
		t.Fatal("lock expired early")
	}
	f.clock.Advance(2 * time.Second)
	if f.guard.Locked() {
		t.Fatal("lock did not expire")
	}

	f.fail(t, "admin", 1)
	if !f.guard.Locked() {
		t.Fatal("one failure after expiry must re-lock")
	}
}

func TestResetClearsLock(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.fail(t, "admin", maxFailures)
	f.guard.Reset()
	if f.guard.Locked() {
		t.Fatal("still locked after reset")
	}
	if err := f.login("admin", correctGuess); err != nil {
		t.Fatalf("login after reset: %v", err)
	}
}

func TestUnknownUsernameNeverCounts(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.fail(t, "someone-else", maxFailures*3)
	if f.guard.Locked() {
		t.Fatal("failures for an unknown username locked the real account")
	}
}

func TestSuccessfulPasswordDoesNotClearCount(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	for range maxFailures - 1 {
		f.guard.RecordFailure()
	}
	if err := f.login("admin", correctGuess); err != nil {
		t.Fatalf("login: %v", err)
	}
	if !f.guard.RecordFailure() {
		t.Fatal("a correct password alone must not reset the count: a second factor may still be pending")
	}
}

func TestUnclaimedAccountNeverLocks(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	for range maxFailures * 2 {
		err := f.guard.CheckPassword(t.Context(), "client", true, "", wrongGuess)
		if !errors.Is(err, lockout.ErrInvalidCredentials) {
			t.Fatalf("got %v, want ErrInvalidCredentials", err)
		}
	}
	if f.guard.Locked() {
		t.Fatal("an unclaimed account locked")
	}
}

// The password check is slow, so a burst of parallel guesses must be charged
// before it runs, not after.
func TestConcurrentWrongAttemptsNeverExceedLimit(t *testing.T) {
	t.Parallel()
	const attempts = 64
	var checked atomic.Int32
	f := newFixture(t, func(c *lockout.Config) {
		c.MaxConcurrentVerifies = attempts
		c.Verify = func(hash, plaintext string) (bool, error) {
			checked.Add(1)
			return password.Verify(hash, plaintext)
		}
	})

	var invalid, locked atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range attempts {
		wg.Go(func() {
			<-start
			err := f.guard.CheckPassword(t.Context(), fmt.Sprintf("client-%d", i), true, f.hash, wrongGuess)
			switch {
			case errors.Is(err, lockout.ErrInvalidCredentials):
				invalid.Add(1)
			case errors.Is(err, lockout.ErrLocked):
				locked.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()

	if got := invalid.Load(); got > maxFailures {
		t.Fatalf("%d password checks ran for the real account, limit is %d", got, maxFailures)
	}
	if got := invalid.Load() + locked.Load(); got != attempts {
		t.Fatalf("accounted for %d of %d attempts", got, attempts)
	}
	if !f.guard.Locked() {
		t.Fatal("account not locked after the burst")
	}
}

func TestAttemptSlotIsReleasedOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	release, ok := f.guard.BeginAttempt()
	if !ok {
		t.Fatal("gate refused a clean account")
	}
	release(true)
	release(false) // a second call must not record a failure
	for range maxFailures {
		next, admitted := f.guard.BeginAttempt()
		if !admitted {
			t.Fatal("slot leaked: gate refused before the limit")
		}
		next(true)
	}
}

func TestFailedSecondFactorCountsAndLocks(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	for range maxFailures {
		release, ok := f.guard.BeginAttempt()
		if !ok {
			t.Fatal("refused before the limit")
		}
		release(false)
	}
	if _, ok := f.guard.BeginAttempt(); ok {
		t.Fatal("attempt admitted while locked")
	}
	if !f.guard.Locked() {
		t.Fatal("not locked after repeated second-factor failures")
	}
}

// Invented names must take no slot, or a flood of them would lock the
// administrator out.
func TestBogusUsernameFloodDoesNotLockRealAccount(t *testing.T) {
	t.Parallel()
	var hashes atomic.Int32
	f := newFixture(t, func(c *lockout.Config) {
		c.Verify = func(hash, plaintext string) (bool, error) {
			hashes.Add(1)
			return password.Verify(hash, plaintext)
		}
	})

	// Waves no wider than the global cap, each client distinct, so the
	// hashing caps themselves refuse nothing.
	const waves, flood = 10, 10 * globalCap
	for wave := range waves {
		var wg sync.WaitGroup
		for i := range globalCap {
			wg.Go(func() {
				name := fmt.Sprintf("nobody-%d-%d", wave, i)
				if err := f.login(name, wrongGuess); !errors.Is(err, lockout.ErrInvalidCredentials) {
					t.Errorf("bogus username: got %v, want ErrInvalidCredentials", err)
				}
			})
		}
		wg.Wait()
	}

	if got := hashes.Load(); got != flood {
		t.Errorf("bogus usernames ran %d password hashes, want %d: timing would reveal which names exist", got, flood)
	}
	if f.guard.Locked() {
		t.Fatal("bogus usernames locked the real account")
	}
	if err := f.login("admin", correctGuess); err != nil {
		t.Fatalf("real login after a bogus flood: %v", err)
	}
}

// A locked real account must cost what an unknown username costs, or response
// time names the real account.
func TestLockedAttemptStillPaysForAHash(t *testing.T) {
	t.Parallel()
	var hashes atomic.Int32
	var counting atomic.Bool
	f := newFixture(t, func(c *lockout.Config) {
		c.Verify = func(hash, plaintext string) (bool, error) {
			if counting.Load() {
				hashes.Add(1)
			}
			return password.Verify(hash, plaintext)
		}
	})
	f.fail(t, "admin", maxFailures)

	counting.Store(true)
	if err := f.login("admin", correctGuess); !errors.Is(err, lockout.ErrLocked) {
		t.Fatalf("got %v, want ErrLocked", err)
	}
	if got := hashes.Load(); got != 1 {
		t.Fatalf("locked attempt ran %d verifies, want 1 (dummy)", got)
	}
}

// A refusal by the hashing caps did no password check, so it is not a guess
// and must not count toward the lock.
func TestBusyRefusalIsNotAFailure(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	var held []func()
	for range clientCap {
		release, err := f.guard.AcquireVerifyForTest(t.Context(), "198.51.100.1")
		if err != nil {
			t.Fatalf("within the cap: %v", err)
		}
		held = append(held, release)
	}
	for range maxFailures * 2 {
		err := f.guard.CheckPassword(t.Context(), "198.51.100.1", true, f.hash, wrongGuess)
		if !errors.Is(err, lockout.ErrBusy) {
			t.Fatalf("got %v, want ErrBusy", err)
		}
	}
	if f.guard.Locked() {
		t.Fatal("capped requests locked the account")
	}
	for _, release := range held {
		release()
	}
	if err := f.guard.CheckPassword(t.Context(), "198.51.100.1", true, f.hash, correctGuess); err != nil {
		t.Fatalf("login once the slots freed: %v", err)
	}
}

// Hash shares the hashing caps with logins, so setup and recovery cannot be
// used to start unbounded derivations, and a refusal never calls fn.
func TestHashRunsUnderTheHashingCaps(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	var held []func()
	for range clientCap {
		release, err := f.guard.AcquireVerifyForTest(t.Context(), "198.51.100.1")
		if err != nil {
			t.Fatalf("within the cap: %v", err)
		}
		held = append(held, release)
	}
	called := false
	err := f.guard.Hash(t.Context(), "198.51.100.1", func() error { called = true; return nil })
	if !errors.Is(err, lockout.ErrBusy) || called {
		t.Fatalf("Hash over the client cap = %v (fn called %v); want ErrBusy, not called", err, called)
	}
	for _, release := range held {
		release()
	}
	want := errors.New("fn result")
	if err = f.guard.Hash(t.Context(), "198.51.100.1", func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("Hash with a free slot = %v, want fn's error", err)
	}
	if f.guard.Locked() {
		t.Fatal("Hash counted toward the lock")
	}
}
