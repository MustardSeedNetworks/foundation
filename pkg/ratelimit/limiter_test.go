// SPDX-License-Identifier: BUSL-1.1

package ratelimit_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/ratelimit"
)

// fivePerMinute earns a token every 12s and holds five.
var fivePerMinute = ratelimit.Config{Limit: 5, Window: time.Minute}

func TestBurstThenRefill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ratelimit.New(fivePerMinute)
		for i := range 5 {
			d := l.Allow("a")
			if !d.Allowed || d.Remaining != 4-i || d.RetryAfter != 0 {
				t.Fatalf("request %d: got %+v, want allowed with %d remaining", i, d, 4-i)
			}
		}
		if d := l.Allow("a"); d.Allowed || d.RetryAfter != 12*time.Second {
			t.Fatalf("sixth request: got %+v, want refused with RetryAfter 12s", d)
		}

		time.Sleep(6 * time.Second)
		if d := l.Allow("a"); d.Allowed || d.RetryAfter != 6*time.Second {
			t.Fatalf("half a period later: got %+v, want RetryAfter 6s", d)
		}
		time.Sleep(6 * time.Second)
		if d := l.Allow("a"); !d.Allowed || d.Remaining != 0 {
			t.Fatalf("one period later: got %+v, want exactly one token", d)
		}

		time.Sleep(time.Hour)
		if d := l.Peek("a"); !d.Allowed || d.Remaining != 4 {
			t.Fatalf("long idle: got %+v, want a full bucket, never more than burst", d)
		}
	})
}

func TestBurstAboveLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ratelimit.New(ratelimit.Config{Limit: 1, Window: time.Second, Burst: 3})
		allowed := 0
		for range 10 {
			if l.Allow("a").Allowed {
				allowed++
			}
		}
		if allowed != 3 {
			t.Fatalf("allowed %d of an instant burst, want burst 3", allowed)
		}
	})
}

func TestKeysAreIndependent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ratelimit.New(ratelimit.Config{Limit: 1, Window: time.Minute})
		if !l.Allow("a").Allowed || l.Allow("a").Allowed {
			t.Fatal("a: want one allowed then refused")
		}
		if !l.Allow("b").Allowed {
			t.Fatal("b was refused for a's traffic")
		}
	})
}

func TestPeekDoesNotSpend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ratelimit.New(ratelimit.Config{Limit: 2, Window: time.Minute})
		for range 5 {
			if d := l.Peek("a"); !d.Allowed || d.Remaining != 1 {
				t.Fatalf("peek: got %+v, want allowed with 1 remaining", d)
			}
		}
		if l.Len() != 0 {
			t.Fatalf("Peek created %d entries, want none", l.Len())
		}
		l.Allow("a")
		l.Allow("a")
		if d := l.Peek("a"); d.Allowed || d.RetryAfter != 30*time.Second {
			t.Fatalf("peek after spending: got %+v, want refused, RetryAfter 30s", d)
		}
	})
}

func TestReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ratelimit.New(ratelimit.Config{Limit: 1, Window: time.Minute})
		l.Allow("a")
		if l.Allow("a").Allowed {
			t.Fatal("want refused before reset")
		}
		l.Reset("a")
		if !l.Allow("a").Allowed {
			t.Fatal("want allowed after reset")
		}
	})
}

// TestMemoryBound fills the table with an attacker's depleted buckets and
// shows that the table never grows past its bound and that a fresh client
// still gets a full bucket of its own rather than sharing one with the flood.
func TestMemoryBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ratelimit.New(ratelimit.Config{Limit: 3, Window: time.Minute, MaxKeys: 100})
		for i := range 1000 {
			key := fmt.Sprintf("attacker-%d", i)
			for l.Allow(key).Allowed {
			}
		}
		if l.Len() != 100 {
			t.Fatalf("table holds %d keys, want the bound 100", l.Len())
		}
		if d := l.Allow("legit"); !d.Allowed || d.Remaining != 2 {
			t.Fatalf("fresh client after the flood: got %+v, want its own full bucket", d)
		}
		if l.Len() != 100 {
			t.Fatalf("table holds %d keys, want the bound 100", l.Len())
		}
	})
}

// TestEvictionKeepsDepletedBuckets shows a full table gives up the bucket
// closest to full, so cycling new keys cannot hand a depleted client its
// budget back while fuller buckets remain.
func TestEvictionKeepsDepletedBuckets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ratelimit.New(ratelimit.Config{Limit: 3, Window: time.Minute, MaxKeys: 3})
		for l.Allow("depleted").Allowed {
		}
		l.Allow("light-1")
		l.Allow("light-2")
		l.Allow("new-1")
		l.Allow("new-2")
		if l.Len() != 3 {
			t.Fatalf("table holds %d keys, want 3", l.Len())
		}
		if l.Allow("depleted").Allowed {
			t.Fatal("depleted bucket was evicted while fuller ones remained")
		}
	})
}

func TestRefilledBucketsAreEvictedFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ratelimit.New(ratelimit.Config{Limit: 1, Window: time.Minute, MaxKeys: 2})
		l.Allow("a")
		time.Sleep(30 * time.Second)
		l.Allow("b")
		time.Sleep(30 * time.Second) // a has refilled, b has not
		l.Allow("c")
		if l.Allow("b").Allowed {
			t.Fatal("b was evicted although a had refilled")
		}
	})
}

func TestKeySpacesDoNotCollide(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ratelimit.New(ratelimit.Config{Limit: 1, Window: time.Minute})
		long := strings.Repeat("x", 100)
		sum := sha256.Sum256([]byte(long))
		l.Allow(long)
		if !l.Allow(hex.EncodeToString(sum[:])).Allowed {
			t.Fatal("a raw key equal to a long key's hash shared its bucket")
		}
		l.Allow("2001:db8::1")
		if !l.Allow("ip:2001:db8::/64").Allowed {
			t.Fatal("a raw key spelled like an address bucket shared its bucket")
		}
	})
}

func TestAddressBuckets(t *testing.T) {
	tests := []struct {
		name       string
		first, sec string
		shared     bool
	}{
		{name: "IPv6 in one /64 share", first: "2001:db8:1:2::1", sec: "2001:db8:1:2:ffff::9", shared: true},
		{name: "IPv6 zone ignored", first: "fe80::1%eth0", sec: "fe80::2", shared: true},
		{name: "IPv6 in different /64s do not", first: "2001:db8:1:2::1", sec: "2001:db8:1:3::1", shared: false},
		{name: "IPv4 per address", first: "192.0.2.1", sec: "192.0.2.2", shared: false},
		{name: "IPv4-mapped is IPv4", first: "::ffff:192.0.2.1", sec: "192.0.2.1", shared: true},
		{name: "mapped IPv4 not folded into a /64", first: "::ffff:192.0.2.1", sec: "::ffff:192.0.2.2", shared: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := ratelimit.New(ratelimit.Config{Limit: 1, Window: time.Minute})
				l.Allow(tt.first)
				if got := !l.Allow(tt.sec).Allowed; got != tt.shared {
					t.Fatalf("shared = %v, want %v", got, tt.shared)
				}
			})
		})
	}
}

func TestIdleBucketsAreSwept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ratelimit.New(ratelimit.Config{Limit: 5, Window: time.Minute})
		for i := range 100 {
			l.Allow(fmt.Sprintf("10.0.0.%d", i))
		}
		if l.Len() != 100 {
			t.Fatalf("got %d keys, want 100", l.Len())
		}
		time.Sleep(time.Minute)
		l.Allow("10.0.1.1")
		if l.Len() != 1 {
			t.Fatalf("got %d keys after every bucket refilled, want only the new one", l.Len())
		}
	})
}

func TestLongKeysAreBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ratelimit.New(ratelimit.Config{Limit: 1, Window: time.Minute})
		long := strings.Repeat("x", 1<<20)
		l.Allow(long)
		if l.Allow(long).Allowed {
			t.Fatal("a long key must still map to one bucket")
		}
		if l.Allow(long+"y").Allowed == false {
			t.Fatal("distinct long keys must not share a bucket")
		}
	})
}

func TestConcurrentAllow(t *testing.T) {
	l := ratelimit.New(ratelimit.Config{Limit: 50, Window: time.Hour})
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for i := range 100 {
				if l.Allow("shared").Allowed {
					allowed.Add(1)
				}
				l.Allow(fmt.Sprintf("own-%d-%d", g, i))
				l.Peek("shared")
			}
		})
	}
	wg.Wait()
	if allowed.Load() != 50 {
		t.Fatalf("allowed %d concurrent requests on one key, want exactly the burst of 50", allowed.Load())
	}
}

func TestNewRejectsInvalidPolicy(t *testing.T) {
	for _, cfg := range []ratelimit.Config{
		{Limit: 0, Window: time.Minute},
		{Limit: 1, Window: 0},
		{Limit: 1, Window: time.Minute, Burst: -1},
		{Limit: 1, Window: time.Minute, MaxKeys: -1},
		{Limit: 10, Window: 5 * time.Nanosecond},
	} {
		t.Run(fmt.Sprintf("%+v", cfg), func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("New accepted an invalid policy")
				}
			}()
			ratelimit.New(cfg)
		})
	}
}

func TestMiddleware(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ratelimit.New(ratelimit.Config{Limit: 1, Window: time.Minute})
		var tp ratelimit.TrustedProxies
		h := l.Middleware(tp.ClientIP, func(w http.ResponseWriter, _ *http.Request, d ratelimit.Decision) {
			w.Header().Set("Retry-After", fmt.Sprint(int(d.RetryAfter.Seconds())))
			w.WriteHeader(http.StatusTooManyRequests)
		})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))

		serve := func() *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/login", nil)
			req.RemoteAddr = "192.0.2.7:5555"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec
		}
		if rec := serve(); rec.Code != http.StatusNoContent {
			t.Fatalf("first request: status %d, want 204", rec.Code)
		}
		rec := serve()
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "60" {
			t.Fatalf("second request: status %d Retry-After %q, want 429 and 60",
				rec.Code, rec.Header().Get("Retry-After"))
		}
	})
}
