// SPDX-License-Identifier: BUSL-1.1

package update_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/update"
)

// releaseServer is a mirror that publishes latest as its newest tag, and
// counts every request it gets.
type releaseServer struct {
	*httptest.Server
	requests atomic.Int64
}

func newReleaseServer(t *testing.T, latest string) *releaseServer {
	t.Helper()
	rs := &releaseServer{}
	rs.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.requests.Add(1)
		if r.URL.Path != "/latest" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(latest + "\n"))
	}))
	t.Cleanup(rs.Close)
	return rs
}

func newChecker(t *testing.T, client *http.Client, settings update.Settings) (*update.Checker, string) {
	t.Helper()
	dir := t.TempDir()
	if err := update.SaveSettings(dir, settings); err != nil {
		t.Fatal(err)
	}
	return &update.Checker{
		Product: widget,
		DataDir: dir,
		Running: "v0.28.0",
		Client:  client,
		Log:     slog.New(slog.DiscardHandler),
		Now:     func() time.Time { return time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) },
	}, dir
}

func TestCheckerReportsTheNewestRelease(t *testing.T) {
	for _, tc := range []struct {
		name          string
		latest        string
		wantAvailable bool
	}{
		{"newer", "v0.29.0", true},
		{"same", "v0.28.0", false},
		{"older", "v0.27.9", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := newReleaseServer(t, tc.latest)
			c, _ := newChecker(t, rs.Client(), update.Settings{Check: true, Source: rs.URL})

			got, err := c.Check(t.Context())
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if got.Available != tc.wantAvailable || got.Running != "0.28.0" {
				t.Fatalf("Check = %+v; want available=%v", got, tc.wantAvailable)
			}
			// A mirror has no release notes page; only GitHub does.
			if got.NotesURL != "" {
				t.Fatalf("NotesURL = %q for a mirror; want none", got.NotesURL)
			}
			if last, ok := c.Last(); !ok || last != got {
				t.Fatalf("Last = %+v, %v; want the check's result", last, ok)
			}
		})
	}
}

func TestCheckerReportsANetworkFailure(t *testing.T) {
	rs := newReleaseServer(t, "v0.29.0")
	rs.Close()
	c, _ := newChecker(t, rs.Client(), update.Settings{Check: true, Source: rs.URL})

	got, err := c.Check(t.Context())
	if err == nil || got.Error == "" || got.Available {
		t.Fatalf("Check with the source down = %+v, %v; want an error and nothing available", got, err)
	}
	if last, ok := c.Last(); !ok || last.Error == "" {
		t.Fatalf("Last = %+v, %v; want the failure recorded for the UI", last, ok)
	}
}

// Off means off: with neither opt-in set, no part of the check touches the
// network, whatever the saved source.
func TestCheckerMakesNoRequestWhileOff(t *testing.T) {
	rs := newReleaseServer(t, "v0.29.0")
	c, _ := newChecker(t, rs.Client(), update.Settings{Source: rs.URL})

	for range 3 {
		if _, err := c.Check(t.Context()); !errors.Is(err, update.ErrCheckOff) {
			t.Fatalf("Check while off = %v; want ErrCheckOff", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	c.Interval = time.Millisecond
	go func() { c.Run(ctx); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	if n := rs.requests.Load(); n != 0 {
		t.Fatalf("the release server got %d requests while updates were off", n)
	}
	if _, ok := c.Last(); ok {
		t.Fatal("Last reports a check that never ran")
	}
}

// Turning checking off forgets the last result, so the UI stops offering an
// update it is no longer allowed to look for.
func TestCheckerForgetsWhenTurnedOff(t *testing.T) {
	rs := newReleaseServer(t, "v0.29.0")
	c, dir := newChecker(t, rs.Client(), update.Settings{Check: true, Source: rs.URL})
	if _, err := c.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := update.SaveSettings(dir, update.Settings{Source: rs.URL}); err != nil {
		t.Fatal(err)
	}
	before := rs.requests.Load()
	if _, err := c.Check(t.Context()); !errors.Is(err, update.ErrCheckOff) {
		t.Fatalf("Check after turning off = %v; want ErrCheckOff", err)
	}
	if _, ok := c.Last(); ok || rs.requests.Load() != before {
		t.Fatal("a check after turning off still reported or requested")
	}
}

func TestReleaseNotesOnlyForGitHub(t *testing.T) {
	if got := widget.ReleaseNotesURL(update.DefaultSource, "0.29.0"); got !=
		"https://github.com/MustardSeedNetworks/widget/releases/tag/v0.29.0" {
		t.Fatalf("ReleaseNotesURL = %q", got)
	}
	if got := widget.ReleaseNotesURL("/srv/widget", "0.29.0"); got != "" {
		t.Fatalf("ReleaseNotesURL for a directory = %q; want none", got)
	}
}

func TestNewer(t *testing.T) {
	for _, tc := range []struct {
		candidate, running string
		want               bool
	}{
		{"v0.29.0", "0.28.0", true},
		{"0.28.1", "v0.28.0", true},
		{"1.0.0", "0.99.99", true},
		{"0.28.0", "0.28.0", false},
		{"0.27.99", "0.28.0", false},
		{"0.29.0-rc1", "0.28.0", false},
		{"0.29.0", "dev", false},
	} {
		if got := update.Newer(tc.candidate, tc.running); got != tc.want {
			t.Errorf("Newer(%q, %q) = %v; want %v", tc.candidate, tc.running, got, tc.want)
		}
	}
}
