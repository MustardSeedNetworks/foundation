// SPDX-License-Identifier: BUSL-1.1

package recovery

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/MustardSeedNetworks/foundation/pkg/credstore"
	"github.com/MustardSeedNetworks/foundation/pkg/password"
	"github.com/MustardSeedNetworks/foundation/pkg/securedir"
)

func TestMain(m *testing.M) {
	password.UseTestCost()
	os.Exit(m.Run())
}

func newManager(t *testing.T, ttl time.Duration) *Manager {
	t.Helper()
	m, err := New(filepath.Join(t.TempDir(), "recovery"), ttl, Options{Trust: trust(t)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return m
}

func touch(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readToken(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

type recorder struct {
	calls int
	err   error
}

func (r *recorder) apply(context.Context) error {
	r.calls++
	return r.err
}

func TestPollWithoutTrigger(t *testing.T) {
	t.Parallel()
	m := newManager(t, DefaultTTL)
	_, issued, err := m.Poll()
	if err != nil || issued {
		t.Fatalf("Poll = %v, %v; want false, nil", issued, err)
	}
}

func TestPollIssuesOneTokenPerTrigger(t *testing.T) {
	t.Parallel()
	m := newManager(t, DefaultTTL)
	touch(t, m.TriggerPath())

	first, issued, err := m.Poll()
	if err != nil || !issued {
		t.Fatalf("Poll = %v, %v; want true, nil", issued, err)
	}
	if filepath.Base(first.Path) != TokenName {
		t.Errorf("token file = %q", first.Path)
	}
	if _, err = os.Stat(m.TriggerPath()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("trigger survived issuing a token: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, statErr := os.Stat(first.Path)
		if statErr != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("token file mode = %v, %v; want 600", fi, statErr)
		}
	}

	// A second trigger while the token is live must not replace the token the
	// operator is reading.
	token := readToken(t, first.Path)
	touch(t, m.TriggerPath())
	if _, issued, err = m.Poll(); err != nil || issued {
		t.Fatalf("Poll with a live token = %v, %v; want false, nil", issued, err)
	}
	if got := readToken(t, first.Path); got != token {
		t.Fatalf("token changed from %q to %q while live", token, got)
	}
	if live, ok := m.Outstanding(); !ok || live != first {
		t.Fatalf("Outstanding = %+v, %v; want %+v, true", live, ok, first)
	}
}

func TestOutstanding(t *testing.T) {
	t.Parallel()
	m := newManager(t, DefaultTTL)
	if _, ok := m.Outstanding(); ok {
		t.Fatal("Outstanding before any trigger = true")
	}
	touch(t, m.TriggerPath())
	issued, _, err := m.Poll()
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Recover(t.Context(), readToken(t, issued.Path), (&recorder{}).apply); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Outstanding(); ok {
		t.Fatal("Outstanding after the token was spent = true")
	}
}

func TestPollIssuesAgainAfterExpiry(t *testing.T) {
	t.Parallel()
	// The bubble's clock moves only when the test sleeps, so expiry is
	// exact: no wall-clock margin to lose under -race on a loaded runner.
	synctest.Test(t, func(t *testing.T) {
		m := newManager(t, DefaultTTL)
		touch(t, m.TriggerPath())
		first, _, err := m.Poll()
		if err != nil {
			t.Fatal(err)
		}
		old := readToken(t, first.Path)

		time.Sleep(DefaultTTL)
		touch(t, m.TriggerPath())
		second, issued, err := m.Poll()
		if err != nil || !issued {
			t.Fatalf("Poll after expiry = %v, %v", issued, err)
		}
		if readToken(t, second.Path) == old {
			t.Fatal("expired token was reissued unchanged")
		}
		if err = m.Recover(t.Context(), old, (&recorder{}).apply); !errors.Is(err, ErrMismatch) {
			t.Fatalf("old token error = %v, want ErrMismatch", err)
		}
	})
}

func TestPollRefusesLinkedTrigger(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privilege on Windows; securedir covers reparse points")
	}
	m := newManager(t, DefaultTTL)
	target := filepath.Join(t.TempDir(), "elsewhere")
	touch(t, target)
	if err := os.Symlink(target, m.TriggerPath()); err != nil {
		t.Fatal(err)
	}
	if _, issued, err := m.Poll(); err == nil || issued {
		t.Fatalf("Poll followed a linked trigger: %v, %v", issued, err)
	}
	if _, err := os.Lstat(m.TriggerPath()); err != nil {
		t.Fatalf("a refused trigger was removed: %v", err)
	}
}

func TestRecover(t *testing.T) {
	t.Parallel()
	m := newManager(t, DefaultTTL)
	touch(t, m.TriggerPath())
	issued, _, err := m.Poll()
	if err != nil {
		t.Fatal(err)
	}
	token := readToken(t, issued.Path)
	rec := &recorder{}

	if err = m.Recover(t.Context(), "WRONG", rec.apply); !errors.Is(err, ErrMismatch) || rec.calls != 0 {
		t.Fatalf("wrong token: error = %v, apply calls = %d", err, rec.calls)
	}

	failure := errors.New("disk full")
	rec.err = failure
	if err = m.Recover(t.Context(), token, rec.apply); !errors.Is(err, failure) {
		t.Fatalf("failed apply: error = %v, want its own error", err)
	}
	rec.err = nil

	if err = m.Recover(t.Context(), token, rec.apply); err != nil {
		t.Fatalf("Recover after a failed apply: %v", err)
	}
	if rec.calls != 2 {
		t.Fatalf("apply ran %d times, want 2 (one failed, one succeeded)", rec.calls)
	}
	if err = m.Recover(t.Context(), token, rec.apply); !errors.Is(err, ErrNoToken) {
		t.Fatalf("second Recover error = %v, want ErrNoToken", err)
	}
	if _, err = os.Stat(issued.Path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("token file survived recovery: %v", err)
	}
}

func TestRecoverWithoutTrigger(t *testing.T) {
	t.Parallel()
	m := newManager(t, DefaultTTL)
	if err := m.Recover(t.Context(), "x", (&recorder{}).apply); !errors.Is(err, ErrNoToken) {
		t.Fatalf("error = %v, want ErrNoToken", err)
	}
}

// The contract Apply documents: against the real credential store, recovery
// replaces the hash, clears both second factors, bumps the epoch and survives a
// reopen, in a single Update.
func TestRecoverThroughCredstore(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "auth")
	store, err := credstore.Open(dir, credstore.Options{Trust: trust(t)})
	if err != nil {
		t.Fatal(err)
	}
	oldHash, err := password.Hash("the old password 1")
	if err != nil {
		t.Fatal(err)
	}
	err = store.Update(func(a *credstore.Account) error {
		a.Username = "admin"
		a.PasswordHash = oldHash
		a.TOTPSecret = "JBSWY3DPEHPK3PXP"
		a.Passkeys = []credstore.Passkey{{
			Name:       "laptop",
			CreatedAt:  time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
			Credential: webauthn.Credential{ID: []byte{1}, PublicKey: []byte{2}},
		}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.Account()
	if err != nil {
		t.Fatal(err)
	}

	newHash, err := password.Hash("the new password 2")
	if err != nil {
		t.Fatal(err)
	}
	apply := func(context.Context) error {
		return store.Update(func(a *credstore.Account) error {
			a.PasswordHash = newHash
			a.TOTPSecret = ""
			a.Passkeys = nil
			return nil
		})
	}
	m := newManager(t, DefaultTTL)
	touch(t, m.TriggerPath())
	issued, _, err := m.Poll()
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Recover(t.Context(), readToken(t, issued.Path), apply); err != nil {
		t.Fatalf("Recover: %v", err)
	}

	reopened, err := credstore.Open(dir, credstore.Options{Trust: trust(t)})
	if err != nil {
		t.Fatal(err)
	}
	after, err := reopened.Account()
	if err != nil {
		t.Fatal(err)
	}
	if after.PasswordHash != newHash {
		t.Error("password hash was not replaced")
	}
	if after.TOTPSecret != "" || len(after.Passkeys) != 0 {
		t.Errorf("second factors survived recovery: totp=%q passkeys=%d", after.TOTPSecret, len(after.Passkeys))
	}
	if after.Epoch <= before.Epoch {
		t.Errorf("epoch %d did not move past %d", after.Epoch, before.Epoch)
	}
	if after.Username != "admin" || string(after.UserHandle) != string(before.UserHandle) {
		t.Error("recovery changed the identity")
	}
}

// trust is the process identity on Windows, where a temporary directory sits
// under a user profile that securedir does not trust by default.
func trust(t *testing.T) securedir.Options {
	t.Helper()
	opts, err := credstore.ProcessTrust()
	if err != nil {
		t.Fatalf("ProcessTrust: %v", err)
	}
	return opts
}
