// SPDX-License-Identifier: BUSL-1.1

package ratelimit

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// TrustedProxies is the set of hops whose forwarding headers may name the
// client. The zero value trusts no one: every request is keyed on its TCP
// peer. Nothing is trusted implicitly, loopback included; a product that
// fronts itself with a same-host proxy by default lists loopback itself.
type TrustedProxies struct {
	prefixes []netip.Prefix
}

// ParseTrustedProxies parses a comma-separated list of addresses and CIDR
// prefixes ("127.0.0.1,::1,10.0.0.0/8"). A bare address is a single host.
//
// A malformed entry is an error rather than skipped, so a typo cannot
// silently leave a deployment keyed on its proxy. A prefix covering every
// address ("0.0.0.0/0", "::/0") is refused: trusting every peer makes
// X-Forwarded-For spoofable by any client. An empty list is the zero value.
func ParseTrustedProxies(list string) (TrustedProxies, error) {
	var tp TrustedProxies
	for entry := range strings.SplitSeq(list, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		var prefix netip.Prefix
		if strings.Contains(entry, "/") {
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				return TrustedProxies{}, fmt.Errorf("trusted proxy %q: %w", entry, err)
			}
			prefix = p
		} else {
			addr, err := netip.ParseAddr(entry)
			if err != nil {
				return TrustedProxies{}, fmt.Errorf("trusted proxy %q: %w", entry, err)
			}
			addr = canonical(addr)
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Bits() == 0 {
			return TrustedProxies{}, fmt.Errorf("trusted proxy %q trusts every peer, which makes "+
				"X-Forwarded-For spoofable by any client", entry)
		}
		tp.prefixes = append(tp.prefixes, prefix.Masked())
	}
	return tp, nil
}

// Len reports how many entries are trusted.
func (t TrustedProxies) Len() int { return len(t.prefixes) }

// ClientIP returns the address a security decision about r may be keyed on.
//
// It is the TCP peer, unless the peer is a trusted hop. Then X-Forwarded-For
// is read right to left: each proxy appends the peer it saw, so the
// rightmost entries are the ones our trusted chain recorded and the leftmost
// is whatever the client chose to send. The walk skips trusted hops and
// stops at the first address the chain does not vouch for. An entry that
// does not parse stops the walk too, and the last trusted hop is returned,
// so a malformed header cannot reach past it. X-Real-IP is consulted only
// when there is no X-Forwarded-For.
//
// The result is canonical (IPv4-mapped IPv6 unmapped, zone dropped) so one
// client has one key. A peer that is not an IP address (a unix socket) is
// returned as is.
func (t TrustedProxies) ClientIP(r *http.Request) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	addr, err := netip.ParseAddr(peer)
	if err != nil {
		return peer
	}
	addr = canonical(addr)
	if !t.trusts(addr) {
		return addr.String()
	}

	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		last := addr
		for _, raw := range slices.Backward(strings.Split(strings.Join(xff, ","), ",")) {
			entry := strings.TrimSpace(raw)
			if entry == "" {
				continue
			}
			hop, err := netip.ParseAddr(entry)
			if err != nil {
				return last.String()
			}
			hop = canonical(hop)
			if !t.trusts(hop) {
				return hop.String()
			}
			last = hop
		}
		return last.String()
	}
	if xri, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
		return canonical(xri).String()
	}
	return addr.String()
}

func (t TrustedProxies) trusts(addr netip.Addr) bool {
	for _, p := range t.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// canonical folds the spellings of one host into one: a dual-stack listener
// reports an IPv4 peer as ::ffff:a.b.c.d, and a link-local peer carries a
// zone no prefix contains.
func canonical(addr netip.Addr) netip.Addr {
	return addr.Unmap().WithZone("")
}
