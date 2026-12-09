// SPDX-License-Identifier: BUSL-1.1

package session_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/session"
)

func (f *fixture) begin(t *testing.T) session.Pending {
	t.Helper()
	p, err := f.m.BeginSecondFactor("admin")
	if err != nil {
		t.Fatalf("BeginSecondFactor: %v", err)
	}
	return p
}

func TestSecondFactor_FinishOpensOneSession(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	p := f.begin(t)
	if want := f.clock.Now().Add(session.PendingTTL); !p.Expires.Equal(want) {
		t.Errorf("Expires = %v, want %v", p.Expires, want)
	}
	if user, err := f.m.PendingUser(p.Token); err != nil || user != "admin" {
		t.Fatalf("PendingUser = %q, %v", user, err)
	}
	tok, err := f.m.FinishSecondFactor(p.Token, "admin")
	if err != nil {
		t.Fatalf("FinishSecondFactor: %v", err)
	}
	c, err := f.m.Authenticate(tok.Access)
	if err != nil || c.Username != "admin" || c.Kind != session.KindBrowser {
		t.Fatalf("Authenticate = %+v, %v", c, err)
	}
	if _, err := f.m.Refresh(tok.Refresh); err != nil {
		t.Fatalf("the finished session cannot refresh: %v", err)
	}
	if f.m.PendingEntries() != 0 {
		t.Error("pending state survived the finish")
	}
}

// A pending token proves only the password stage. Every path that grants or
// names a session refuses it.
func TestSecondFactor_PendingTokenIsNotASessionCredential(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	other := f.start(t)
	p := f.begin(t)

	if _, err := f.m.Authenticate(p.Token); !errors.Is(err, session.ErrInvalidToken) {
		t.Errorf("Authenticate accepted a pending token: %v", err)
	}
	if _, err := f.m.Refresh(p.Token); !errors.Is(err, session.ErrInvalidToken) {
		t.Errorf("Refresh accepted a pending token: %v", err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/logout", nil)
	r.Header.Set("Authorization", "Bearer "+p.Token)
	r.AddCookie(browserCookie("_refresh", p.Token))
	if got := f.m.Logout(httptest.NewRecorder(), r); got != "" {
		t.Errorf("Logout named a session from a pending token: %q", got)
	}
	// None of that spent or disturbed anything.
	if !f.valid(other.Access) {
		t.Error("another session was disturbed")
	}
	if _, err := f.m.FinishSecondFactor(p.Token, "admin"); err != nil {
		t.Errorf("pending token lost by the refused uses: %v", err)
	}

	// The reverse: session credentials are not pending tokens.
	for name, tok := range map[string]string{"access": other.Access, "refresh": other.Refresh} {
		if _, err := f.m.PendingUser(tok); !errors.Is(err, session.ErrInvalidToken) {
			t.Errorf("PendingUser accepted a %s token: %v", name, err)
		}
		if _, err := f.m.FinishSecondFactor(tok, "admin"); !errors.Is(err, session.ErrInvalidToken) {
			t.Errorf("FinishSecondFactor accepted a %s token: %v", name, err)
		}
	}
	local, err := f.m.IssueLocal("admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.FinishSecondFactor(local.Token, "admin"); !errors.Is(err, session.ErrInvalidToken) {
		t.Errorf("FinishSecondFactor accepted a local credential: %v", err)
	}
}

func TestSecondFactor_Refusals(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// misuse runs between begin and finish and returns the username
		// finish is called with.
		misuse func(f *fixture, p session.Pending) string
	}{
		{"replayed after a finish", func(f *fixture, p session.Pending) string {
			if _, err := f.m.FinishSecondFactor(p.Token, "admin"); err != nil {
				panic(err)
			}
			return "admin"
		}},
		{"spent by a wrong code", func(f *fixture, p session.Pending) string {
			f.m.SpendPending(p.Token)
			return "admin"
		}},
		{"expired", func(f *fixture, _ session.Pending) string {
			f.clock.Advance(session.PendingTTL)
			return "admin"
		}},
		{"account epoch moved on", func(f *fixture, _ session.Pending) string {
			f.epoch.Add(1)
			return "admin"
		}},
		{"epoch unreadable", func(f *fixture, _ session.Pending) string {
			f.epoch.Store(0)
			return "admin"
		}},
		{"revoked with every session", func(f *fixture, _ session.Pending) string {
			f.m.RevokeAll()
			return "admin"
		}},
		{"wrong user", func(*fixture, session.Pending) string { return "root" }},
		{"wrong user, same prefix", func(*fixture, session.Pending) string { return "admin2" }},
		{"empty user", func(*fixture, session.Pending) string { return "" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			p := f.begin(t)
			user := tt.misuse(f, p)
			before := f.m.PendingEntries()
			if _, err := f.m.FinishSecondFactor(p.Token, user); !errors.Is(err, session.ErrInvalidToken) {
				t.Fatalf("FinishSecondFactor = %v, want ErrInvalidToken", err)
			}
			if _, err := f.m.PendingUser(p.Token); !errors.Is(err, session.ErrInvalidToken) {
				t.Errorf("token still live after a refused finish: %v", err)
			}
			if f.m.PendingEntries() > before {
				t.Error("a refusal added pending state")
			}
			// A refused finish is spent: even the right user cannot retry it.
			f.epoch.Store(1)
			if _, err := f.m.FinishSecondFactor(p.Token, "admin"); !errors.Is(err, session.ErrInvalidToken) {
				t.Errorf("a refused token was redeemable afterwards: %v", err)
			}
		})
	}
}

func TestSecondFactor_PendingUserDoesNotSpendAndRefusesWhatFinishRefuses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	p := f.begin(t)
	for range 3 {
		if _, err := f.m.PendingUser(p.Token); err != nil {
			t.Fatalf("PendingUser spent the token: %v", err)
		}
	}
	f.clock.Advance(session.PendingTTL - time.Nanosecond)
	if _, err := f.m.PendingUser(p.Token); err != nil {
		t.Fatalf("refused before expiry: %v", err)
	}
	f.clock.Advance(time.Nanosecond)
	if _, err := f.m.PendingUser(p.Token); !errors.Is(err, session.ErrInvalidToken) {
		t.Fatalf("accepted at expiry: %v", err)
	}

	q := f.begin(t)
	f.epoch.Add(1)
	if _, err := f.m.PendingUser(q.Token); !errors.Is(err, session.ErrInvalidToken) {
		t.Fatalf("accepted across an epoch change: %v", err)
	}
	if _, err := f.m.PendingUser(""); !errors.Is(err, session.ErrInvalidToken) {
		t.Fatalf("accepted an empty token: %v", err)
	}
}

func TestSecondFactor_BeginFailsClosedWithoutEpoch(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.epoch.Store(0)
	if _, err := f.m.BeginSecondFactor("admin"); !errors.Is(err, session.ErrNoEpoch) {
		t.Fatalf("BeginSecondFactor = %v, want ErrNoEpoch", err)
	}
	if f.m.PendingEntries() != 0 {
		t.Fatal("pending state recorded without an epoch")
	}
}

func TestSecondFactor_ConcurrentFinishYieldsOneSession(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	p := f.begin(t)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := f.m.FinishSecondFactor(p.Token, "admin"); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if got := wins.Load(); got != 1 {
		t.Fatalf("%d finishes succeeded, want exactly 1", got)
	}
}

func TestSecondFactor_PendingIsBoundedAndSwept(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	browser := f.start(t)
	oldest := f.begin(t)
	f.clock.Advance(time.Second)
	for range session.MaxPending - 1 {
		f.begin(t)
		f.clock.Advance(time.Millisecond)
	}
	if _, err := f.m.PendingUser(oldest.Token); err != nil {
		t.Fatalf("dropped before the cap: %v", err)
	}
	newest := f.begin(t)
	if f.m.PendingEntries() != session.MaxPending {
		t.Fatalf("PendingEntries = %d, want %d", f.m.PendingEntries(), session.MaxPending)
	}
	if _, err := f.m.PendingUser(oldest.Token); !errors.Is(err, session.ErrInvalidToken) {
		t.Fatal("the oldest pending token survived the cap")
	}
	if _, err := f.m.PendingUser(newest.Token); err != nil {
		t.Fatalf("the newest was dropped: %v", err)
	}
	if !f.valid(browser.Access) {
		t.Fatal("pending tokens evicted a browser session")
	}

	f.clock.Advance(session.PendingTTL)
	f.begin(t)
	if got := f.m.PendingEntries(); got != 1 {
		t.Fatalf("expired pending state not swept: %d entries", got)
	}
}
