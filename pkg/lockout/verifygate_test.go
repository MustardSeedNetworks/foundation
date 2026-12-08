// SPDX-License-Identifier: BUSL-1.1

package lockout

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

const (
	testPerClient = 2
	testGlobal    = 8
)

func TestVerifyGate_OneClientCannotExceedItsCap(t *testing.T) {
	t.Parallel()
	g := newVerifyGate(testPerClient, testGlobal, time.Second)

	var releases []func()
	for range testPerClient {
		release, err := g.acquire(t.Context(), "198.51.100.1")
		if err != nil {
			t.Fatalf("within the per-client cap: %v", err)
		}
		releases = append(releases, release)
	}
	// Over the cap: refused at once, not queued.
	begin := time.Now()
	if _, err := g.acquire(t.Context(), "198.51.100.1"); !errors.Is(err, ErrBusy) {
		t.Fatalf("over the per-client cap: got %v, want ErrBusy", err)
	}
	if time.Since(begin) > 500*time.Millisecond {
		t.Error("per-client refusal waited instead of refusing at once")
	}

	// A different client is unaffected while the flood holds its slots.
	other, err := g.acquire(t.Context(), "198.51.100.2")
	if err != nil {
		t.Fatalf("a different client was refused during a flood: %v", err)
	}
	other()

	releases[0]()
	releases[0]() // releasing twice frees one slot, not two
	again, err := g.acquire(t.Context(), "198.51.100.1")
	if err != nil {
		t.Fatalf("after a release: %v", err)
	}
	if _, err = g.acquire(t.Context(), "198.51.100.1"); !errors.Is(err, ErrBusy) {
		t.Fatalf("double release freed two slots: got %v", err)
	}
	again()
	releases[1]()
}

func TestVerifyGate_GlobalBackstopQueuesThenRefuses(t *testing.T) {
	t.Parallel()
	const wait = 300 * time.Millisecond
	g := newVerifyGate(testPerClient, testGlobal, wait)

	releases := make([]func(), 0, testGlobal)
	for i := range testGlobal {
		release, err := g.acquire(t.Context(), fmt.Sprintf("203.0.113.%d", i))
		if err != nil {
			t.Fatalf("filling the backstop: %v", err)
		}
		releases = append(releases, release)
	}

	// Saturated: a waiter is queued, and gets in when a slot frees in time.
	time.AfterFunc(50*time.Millisecond, releases[0])
	queued, err := g.acquire(t.Context(), "192.0.2.50")
	if err != nil {
		t.Fatalf("a queued request was refused although a slot freed in time: %v", err)
	}

	// Still saturated and nothing frees: refused after the bounded wait.
	begin := time.Now()
	if _, err = g.acquire(t.Context(), "192.0.2.51"); !errors.Is(err, ErrBusy) {
		t.Fatalf("saturated: got %v, want ErrBusy", err)
	}
	if waited := time.Since(begin); waited < wait-50*time.Millisecond {
		t.Errorf("refused after %v, want the bounded wait first", waited)
	}

	// A cancelled request stops waiting and is refused.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = g.acquire(ctx, "192.0.2.52"); !errors.Is(err, ErrBusy) {
		t.Fatalf("cancelled context: got %v", err)
	}

	queued()
	for _, release := range releases[1:] {
		release()
	}
}

func TestVerifyGate_RefusalsLeaveNoClientState(t *testing.T) {
	t.Parallel()
	g := newVerifyGate(1, 1, 20*time.Millisecond)
	hold, err := g.acquire(t.Context(), "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.acquire(t.Context(), "b"); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v, want ErrBusy", err)
	}
	hold()
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.clients) != 0 {
		t.Fatalf("client map retained %d entries", len(g.clients))
	}
}
