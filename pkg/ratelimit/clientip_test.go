// SPDX-License-Identifier: BUSL-1.1

package ratelimit_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/ratelimit"
)

func TestParseTrustedProxies(t *testing.T) {
	tests := []struct {
		list    string
		want    int
		wantErr bool
	}{
		{list: "", want: 0},
		{list: " , ", want: 0},
		{list: "127.0.0.1,::1", want: 2},
		{list: "10.0.0.0/8, 192.168.1.0/24 ,2001:db8::/32", want: 3},
		{list: "::ffff:10.0.0.1", want: 1},
		{list: "0.0.0.0/0", wantErr: true},
		{list: "10.0.0.0/8,::/0", wantErr: true},
		{list: "10.0.0.0/8,not-an-ip", wantErr: true},
		{list: "10.0.0.0/33", wantErr: true},
		{list: "fe80::1%eth0", want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.list, func(t *testing.T) {
			tp, err := ratelimit.ParseTrustedProxies(tt.list)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && tp.Len() != tt.want {
				t.Fatalf("Len = %d, want %d", tp.Len(), tt.want)
			}
		})
	}
}

func TestClientIP(t *testing.T) {
	tests := []struct {
		name    string
		trusted string
		remote  string
		xff     []string
		realIP  string
		want    string
	}{
		{name: "peer, no proxy", remote: "192.0.2.7:443", want: "192.0.2.7"},
		{name: "spoofed XFF without a trusted proxy is ignored",
			remote: "192.0.2.7:443", xff: []string{"203.0.113.9"}, want: "192.0.2.7"},
		{name: "spoofed X-Real-IP without a trusted proxy is ignored",
			remote: "192.0.2.7:443", realIP: "203.0.113.9", want: "192.0.2.7"},
		{name: "loopback is not trusted implicitly",
			remote: "127.0.0.1:443", xff: []string{"203.0.113.9"}, want: "127.0.0.1"},
		{name: "untrusted peer in another list's range",
			trusted: "10.0.0.0/8", remote: "192.0.2.7:443", xff: []string{"203.0.113.9"}, want: "192.0.2.7"},
		{name: "trusted proxy names the client",
			trusted: "127.0.0.1,::1", remote: "127.0.0.1:50000", xff: []string{"198.51.100.10"}, want: "198.51.100.10"},
		{name: "client-prepended entry is not believed",
			trusted: "10.0.0.0/8", remote: "10.0.0.2:1", xff: []string{"6.6.6.6, 198.51.100.10"}, want: "198.51.100.10"},
		{name: "trusted hops in the chain are skipped",
			trusted: "10.0.0.0/8", remote: "10.0.0.2:1", xff: []string{"6.6.6.6, 198.51.100.10, 10.0.0.5"}, want: "198.51.100.10"},
		{name: "chain split across header lines",
			trusted: "10.0.0.0/8", remote: "10.0.0.2:1", xff: []string{"6.6.6.6", "198.51.100.10, 10.0.0.5"}, want: "198.51.100.10"},
		{name: "malformed entry stops the walk at the last trusted hop",
			trusted: "10.0.0.0/8", remote: "10.0.0.2:1", xff: []string{"198.51.100.10, garbage, 10.0.0.5"}, want: "10.0.0.5"},
		{name: "all hops trusted returns the furthest",
			trusted: "10.0.0.0/8", remote: "10.0.0.2:1", xff: []string{"10.0.0.9, 10.0.0.5"}, want: "10.0.0.9"},
		{name: "X-Real-IP from a trusted proxy",
			trusted: "10.0.0.0/8", remote: "10.0.0.2:1", realIP: " 198.51.100.10 ", want: "198.51.100.10"},
		{name: "malformed X-Real-IP falls back to the peer",
			trusted: "10.0.0.0/8", remote: "10.0.0.2:1", realIP: "nope", want: "10.0.0.2"},
		{name: "XFF wins over X-Real-IP",
			trusted: "10.0.0.0/8", remote: "10.0.0.2:1", xff: []string{"198.51.100.10"}, realIP: "198.51.100.99",
			want: "198.51.100.10"},
		{name: "IPv6 peer", remote: "[2001:db8::7]:443", want: "2001:db8::7"},
		{name: "IPv6 peer spelled long is canonical",
			remote: "[2001:0db8:0000::0007]:443", want: "2001:db8::7"},
		{name: "IPv6 zone is dropped", remote: "[fe80::1%eth0]:443", want: "fe80::1"},
		{name: "IPv4-mapped peer is unmapped", remote: "[::ffff:192.0.2.7]:443", want: "192.0.2.7"},
		{name: "IPv4-mapped peer matches an IPv4 trust entry",
			trusted: "10.0.0.0/8", remote: "[::ffff:10.0.0.2]:1", xff: []string{"2001:db8::9"}, want: "2001:db8::9"},
		{name: "trusted IPv6 proxy",
			trusted: "::1", remote: "[::1]:1", xff: []string{"::ffff:198.51.100.10"}, want: "198.51.100.10"},
		{name: "peer without a port", remote: "192.0.2.7", want: "192.0.2.7"},
		{name: "non-IP peer is returned as is", remote: "@", xff: []string{"203.0.113.9"}, want: "@"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tp, err := ratelimit.ParseTrustedProxies(tt.trusted)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.RemoteAddr = tt.remote
			for _, v := range tt.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			if tt.realIP != "" {
				req.Header.Set("X-Real-IP", tt.realIP)
			}
			if got := tp.ClientIP(req); got != tt.want {
				t.Fatalf("ClientIP = %q, want %q", got, tt.want)
			}
		})
	}
}
