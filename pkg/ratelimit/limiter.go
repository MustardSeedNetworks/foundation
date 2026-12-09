// SPDX-License-Identifier: BUSL-1.1

// Package ratelimit is the fleet's request limiter: a token bucket per key
// (a client address, an account name) with bounded memory, plus the one
// client-address extraction every product keys its buckets on. It is
// mechanism only. The rate, the burst, which routes are metered and what a
// refusal looks like on the wire stay in each product. See ADR 0007.
//
// Each bucket is kept as one theoretical arrival time (GCRA), so a key costs a
// timestamp, refill is exact integer arithmetic, and a bucket that has refilled
// to its burst carries no information: dropping it is indistinguishable from
// keeping it. When the table is full, a new client still gets a bucket of its
// own: a refilled bucket is evicted if one is found, otherwise the sampled
// bucket closest to full, so a depleted one is the last thing evicted.
//
// A key that parses as an IPv6 address is bucketed on its /64, the unit one
// host is normally handed; an IPv4 address (mapped or not) on itself.
package ratelimit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// DefaultMaxKeys is the table size a [Config] gets when it names none. An
// entry costs well under 200 bytes, so the default bounds the table near
// 10 MiB while making it expensive to cycle every other client out.
const DefaultMaxKeys = 65536

// maxKeyBytes bounds what one entry's key can cost. Longer keys are stored
// as their SHA-256, so a caller keying on a client-supplied string (an
// account name) cannot grow the table with long keys.
const maxKeyBytes = 64

// evictionSample is how many entries a full table inspects to pick one to
// evict.
const evictionSample = 32

// IPv6 clients are bucketed on this prefix length.
const ipv6BucketBits = 64

// Config is a limiter's policy, chosen by the product.
type Config struct {
	// Limit tokens refill evenly across Window: one every Window/Limit.
	Limit  int
	Window time.Duration
	// Burst is the bucket's capacity. Zero means Limit.
	Burst int
	// MaxKeys bounds the table. Zero means DefaultMaxKeys.
	MaxKeys int
}

// Decision is the outcome of one check.
type Decision struct {
	// Allowed reports whether the request may proceed.
	Allowed bool
	// Remaining is how many more requests the key could make right now.
	Remaining int
	// RetryAfter is how long until the next request would be allowed; zero
	// when Allowed.
	RetryAfter time.Duration
}

// Limiter is a set of token buckets keyed by string. The zero value is not
// usable; construct one with [New]. A Limiter is safe for concurrent use and
// needs no shutdown: it holds no goroutine.
type Limiter struct {
	interval time.Duration // time to earn one token
	capacity time.Duration // burst × interval: how far ahead a key may borrow
	burst    int
	maxKeys  int

	mu        sync.Mutex
	tat       map[string]time.Time // theoretical arrival time per key
	lastSweep time.Time
}

// New returns a limiter for cfg. A Limit or Window that is not positive, or
// a negative Burst or MaxKeys, is a programming error in the product's policy
// and panics, like [regexp.MustCompile].
func New(cfg Config) *Limiter {
	if cfg.Limit <= 0 || cfg.Window <= 0 || cfg.Burst < 0 || cfg.MaxKeys < 0 {
		panic(fmt.Sprintf("ratelimit: invalid config %+v", cfg))
	}
	burst := cfg.Burst
	if burst == 0 {
		burst = cfg.Limit
	}
	maxKeys := cfg.MaxKeys
	if maxKeys == 0 {
		maxKeys = DefaultMaxKeys
	}
	interval := cfg.Window / time.Duration(cfg.Limit)
	if interval <= 0 {
		panic(fmt.Sprintf("ratelimit: window %s too short for limit %d", cfg.Window, cfg.Limit))
	}
	return &Limiter{
		interval:  interval,
		capacity:  interval * time.Duration(burst),
		burst:     burst,
		maxKeys:   maxKeys,
		tat:       make(map[string]time.Time),
		lastSweep: time.Now(),
	}
}

// Allow spends one token from key's bucket if it has one.
func (l *Limiter) Allow(key string) Decision {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	k := normalize(key)
	if now.Sub(l.lastSweep) >= l.capacity {
		l.sweep(now)
	}
	tat, ok := l.tat[k]
	if !ok && len(l.tat) >= l.maxKeys {
		l.makeRoom(now)
	}
	d := l.decide(tat, now)
	if d.Allowed {
		l.tat[k] = later(tat, now).Add(l.interval)
	}
	return d
}

// Peek reports what [Limiter.Allow] would decide for key without spending a
// token. A product that charges only failures (a login limiter) asks Peek
// before the attempt and calls Allow after a failure.
func (l *Limiter) Peek(key string) Decision {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.decide(l.tat[normalize(key)], now)
}

// Reset refills key's bucket, for a product that forgives a client after a
// successful sign-in.
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.tat, normalize(key))
}

// Len reports how many keys hold their own bucket.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.tat)
}

// Middleware meters every request through l, keyed by key. A refused
// request is answered by reject, which writes the product's 429 (typically
// with the decision's RetryAfter); the next handler is not called.
func (l *Limiter) Middleware(
	key func(*http.Request) string,
	reject func(http.ResponseWriter, *http.Request, Decision),
) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if d := l.Allow(key(r)); !d.Allowed {
				reject(w, r, d)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// decide applies GCRA: a request at now is conforming when, after it, the
// key is no more than capacity ahead of real time.
func (l *Limiter) decide(tat, now time.Time) Decision {
	ahead := later(tat, now).Add(l.interval).Sub(now)
	if ahead > l.capacity {
		return Decision{RetryAfter: ahead - l.capacity}
	}
	return Decision{Allowed: true, Remaining: int((l.capacity - ahead) / l.interval)}
}

// sweep drops every bucket that has refilled to its burst; such a bucket is
// identical to an absent one. Callers hold l.mu.
func (l *Limiter) sweep(now time.Time) {
	for k, tat := range l.tat {
		if !tat.After(now) {
			delete(l.tat, k)
		}
	}
	l.lastSweep = now
}

// makeRoom frees one slot in a full table. It looks at a sample of entries
// (map iteration starts at a random point) rather than the whole table, so a
// flood of new keys costs constant work per request instead of a scan of
// every client under the lock. A refilled bucket in the sample goes first;
// otherwise the sampled bucket closest to full goes, which hands its owner
// the least budget back, so a depleted bucket is the last to be evicted.
// Callers hold l.mu.
func (l *Limiter) makeRoom(now time.Time) {
	var victim string
	var victimTAT time.Time
	seen := 0
	for k, tat := range l.tat {
		if !tat.After(now) {
			delete(l.tat, k)
			return
		}
		if victim == "" || tat.Before(victimTAT) {
			victim, victimTAT = k, tat
		}
		if seen++; seen == evictionSample {
			break
		}
	}
	delete(l.tat, victim)
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// normalize maps a key to its table entry. The three spaces are tagged so a
// key in one can never be spelled as a key in another: a raw key equal to
// another key's hash, or to an address's bucket, stays distinct.
func normalize(key string) string {
	if addr, err := netip.ParseAddr(key); err == nil {
		addr = canonical(addr)
		if addr.Is6() {
			return "ip:" + netip.PrefixFrom(addr, ipv6BucketBits).Masked().String()
		}
		return "ip:" + addr.String()
	}
	if len(key) <= maxKeyBytes {
		return "k:" + key
	}
	sum := sha256.Sum256([]byte(key))
	return "h:" + hex.EncodeToString(sum[:])
}
