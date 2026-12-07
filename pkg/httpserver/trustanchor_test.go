// SPDX-License-Identifier: BUSL-1.1

package httpserver_test

import (
	"crypto/x509"
	"errors"
	"net"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/httpserver"
)

// generated is what SelfSignedCertificate makes for opts, parsed.
func generated(t *testing.T, opts httpserver.CertOptions) *x509.Certificate {
	t.Helper()
	pair, err := httpserver.SelfSignedCertificate(opts)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestCheckTrustAnchor(t *testing.T) {
	t.Parallel()
	opts := httpserver.CertOptions{CommonName: "trellisd", DNSNames: []string{"localhost", "surveyor.local"}}
	mutate := func(f func(c *x509.Certificate)) *x509.Certificate {
		c := *generated(t, opts)
		f(&c)
		return &c
	}
	wideIP := &net.IPNet{IP: net.IPv4(10, 0, 0, 0).To4(), Mask: net.CIDRMask(8, 32)}
	tests := []struct {
		name     string
		cert     *x509.Certificate
		shapeOK  bool
		anchorOK bool
		why      string
	}{
		{"what this package generates", generated(t, opts), true, true, ""},
		{"generated under another hostname", generated(t, httpserver.CertOptions{
			CommonName: "trellisd", DNSNames: []string{"localhost", "old-name.local"},
		}), true, false, "still the product's own for removal; not this host's to trust"},
		{"a leaf", &x509.Certificate{DNSNames: []string{"bank.example"}, KeyUsage: x509.KeyUsageDigitalSignature}, false, true, ""},
		{"another product's", mutate(func(c *x509.Certificate) { c.Subject.CommonName = "seed" }), false, false, ""},
		{"unconstrained", mutate(func(c *x509.Certificate) { c.PermittedDNSDomainsCritical = false }), false, false, ""},
		{"any path length", mutate(func(c *x509.Certificate) { c.MaxPathLenZero, c.MaxPathLen = false, -1 }), false, false, ""},
		{"permits another site", mutate(func(c *x509.Certificate) {
			c.PermittedDNSDomains = append([]string{"bank.example"}, c.PermittedDNSDomains...)
		}), false, false, ""},
		{"no IP constraint", mutate(func(c *x509.Certificate) { c.PermittedIPRanges = nil }), false, false, ""},
		{"a network range", mutate(func(c *x509.Certificate) {
			c.PermittedIPRanges = append(c.PermittedIPRanges[:1:1], wideIP)
		}), false, false, ""},
		{"a permitted URI", mutate(func(c *x509.Certificate) {
			c.PermittedURIDomains = []string{"bank.example"}
		}), false, false, ""},
		{"an excluded subtree", mutate(func(c *x509.Certificate) { c.ExcludedDNSDomains = []string{"x"} }), false, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.cert.IsCA {
				err := httpserver.CheckSelfSignedShape(tt.cert, "trellisd")
				if (err == nil) != tt.shapeOK || (err != nil && !errors.Is(err, httpserver.ErrNotTrustable)) {
					t.Errorf("CheckSelfSignedShape = %v, want ok=%v", err, tt.shapeOK)
				}
			}
			err := httpserver.CheckTrustAnchor(tt.cert, opts)
			if (err == nil) != tt.anchorOK || (err != nil && !errors.Is(err, httpserver.ErrNotTrustable)) {
				t.Errorf("CheckTrustAnchor = %v, want ok=%v %s", err, tt.anchorOK, tt.why)
			}
		})
	}
}
