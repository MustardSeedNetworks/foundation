# ADR 0007 — One rate limiter and one client address for the fleet

**Status:** Accepted
**Date:** 2026-12-08

## Context

Each product carried its own per-client limiter (plan row F-15, owner
decision §24): seed `internal/api/ratelimit.go` (a fixed-window failure
counter with a 15-minute block, plus a sliding-window endpoint limiter),
stem and niac `internal/api/ratelimit` (token buckets over
`golang.org/x/time/rate`) and trellis `internal/auth/ratelimit.go` (a fixed
window). They had drifted in the two places that matter for security:

- **What happens when the table is full.** seed refused every new client, so
  filling the table with spoofed sources locked everyone out. niac evicted
  the oldest entry and trellis an arbitrary one, so cycling addresses handed a
  depleted client a fresh budget. stem fell back to one shared, stricter
  bucket.
- **Which address a request is keyed on.** seed trusted the *leftmost*
  X-Forwarded-For entry from a trusted proxy, which is whatever the client
  chose to send. stem and niac walked right to left, but trusted loopback
  implicitly and returned unparsed header text as the key.

## Decision

`pkg/ratelimit` holds the mechanism; the products keep the policy (rates,
which routes, what a refusal looks like).

**A GCRA token bucket per key.** Each key is one theoretical arrival time.
Refill is exact integer arithmetic, `RetryAfter` falls out of the same
comparison, and a bucket that has refilled to its burst is a timestamp in the
past — indistinguishable from no entry. `Allow` spends a token, `Peek` asks
without spending (a login limiter that charges only failures), `Reset`
forgives a key after a successful sign-in.

**A full table evicts; it never funnels or refuses.** Idle buckets are swept
on access once per refill period, so there is no goroutine and no `Stop`.
When the table is at `MaxKeys` (default 65,536, about 10 MiB), a new key
still gets a full bucket of its own: the limiter samples 32 entries, evicts a
refilled one if it finds one, and otherwise evicts the sampled bucket closest
to full. Sampling keeps the work per request constant under a flood of new
keys instead of a scan of the whole table under the lock.

The alternatives were both worse. Refusing new keys (seed) or funnelling them
into one shared overflow bucket (stem, and this package's first draft) lets an
attacker who fills the table drain that one bucket and lock every new
legitimate client out of sign-in. The cost of evicting is the one niac and
trellis paid: an attacker holding more than `MaxKeys` distinct sources can
cycle a depleted bucket out and get its budget back. With IPv6 keyed per /64
(below) that needs tens of thousands of distinct IPv4 hosts or /64s, at which
point the attacker has that budget anyway, and the sampled victim is the
fullest bucket, so the depleted ones go last. Per-account protection does not
depend on this table: `pkg/lockout` bounds guesses per account.

**Keys live in tagged spaces.** An address key is stored as `ip:` plus its
bucket, a short key as `k:` plus itself, and a key longer than 64 bytes as
`h:` plus its SHA-256, so a caller keying on a client-supplied string cannot
grow memory with long keys, and no raw key can be spelled to collide with a
hashed key or an address bucket.

**One client address, trusted only through an explicit list.**
`TrustedProxies.ClientIP` returns the TCP peer unless the peer is in the
operator's list; then X-Forwarded-For is walked right to left, skipping
trusted hops, and the first untrusted address is the client. A malformed
entry stops the walk at the last trusted hop. Nothing is trusted by default,
loopback included: a product whose default deployment is a same-host proxy
puts loopback in its own default list. The result is canonical (unmapped,
zone dropped), and only parsed addresses become keys. Lists accept bare
addresses and CIDRs; a malformed entry or a `/0` is an error, not a warning.

**IPv6 is bucketed per /64, IPv4 per address.** One host is normally
handed a /64 and can rotate freely inside it, so per-address IPv6 keys would
give one client unlimited fresh buckets. The limiter applies this to any key
that parses as an address, so every call site gets it; `ClientIP` itself
still returns the full address, because logs and audit records want the host,
not its prefix. The cost is that a LAN whose clients share one /64 (SLAAC on
one segment) shares one IPv6 budget per limiter; IPv4 clients on that LAN
are unaffected, and products size auth budgets for a person typing, not a
site.

**No logging in the package.** The decision carries what a product needs to
log or audit; the product logs.

## Consequences

- Behaviour changes on adoption: seed's 15-minute hard block becomes a
  trickle refill at the same average rate; trellis's fixed window becomes a
  refill; stem's constant `Retry-After: 60` and niac's absent one become the
  real wait; IPv6 clients in one /64 share a bucket in every product; a full
  table evicts in every product (seed refused new clients, stem shared a
  stricter bucket).
- stem and niac keep loopback as a trusted hop by listing it in their own
  default; seed and trellis trust nothing unless the operator says so.
- The account lockout stays in `pkg/lockout`; this limiter is per client and
  sits in front of it.
