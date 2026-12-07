// SPDX-License-Identifier: BUSL-1.1

package httpserver

import (
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrNotTrustable marks a certificate that is not safe to make a trusted root:
// a CA whose key could vouch for names other than its own.
var ErrNotTrustable = errors.New("certificate is not safe to trust as a root")

// CheckSelfSignedShape reports whether cert has the shape
// [SelfSignedCertificate] generates, whatever host it was generated on: a CA
// with critical name constraints and a zero path length, whose permitted DNS
// names are exactly its own DNS SANs (non-empty), whose permitted IP ranges
// are exactly the single-host loopback ranges, with no excluded subtrees and
// no permitted email or URI names. commonName, when not empty, must be its
// subject.
//
// It does not compare the names with this host's, so a record of a
// certificate generated under an earlier hostname is still recognised as the
// product's own: use it before removing trust, and [CheckTrustAnchor] before
// adding it.
func CheckSelfSignedShape(cert *x509.Certificate, commonName string) error {
	refuse := func(why string) error { return fmt.Errorf("%w: %s", ErrNotTrustable, why) }
	if commonName != "" && cert.Subject.CommonName != commonName {
		return refuse(fmt.Sprintf("its subject is %q, not %q", cert.Subject.CommonName, commonName))
	}
	if !cert.IsCA || !cert.BasicConstraintsValid {
		return refuse("it is not a CA")
	}
	if !cert.MaxPathLenZero || cert.MaxPathLen != 0 {
		return refuse("its path length is not zero")
	}
	if !cert.PermittedDNSDomainsCritical {
		return refuse("it has no critical name constraints")
	}
	if len(cert.PermittedDNSDomains) == 0 || !sameFold(cert.PermittedDNSDomains, cert.DNSNames) {
		return refuse("its permitted DNS names are not exactly its own names")
	}
	if !sameRanges(cert) {
		return refuse("its permitted IP ranges are not exactly the loopback addresses")
	}
	if len(cert.ExcludedDNSDomains)+len(cert.ExcludedIPRanges)+len(cert.ExcludedEmailAddresses)+
		len(cert.ExcludedURIDomains)+len(cert.PermittedEmailAddresses)+len(cert.PermittedURIDomains) > 0 {
		return refuse("it carries name constraints of a kind this package never generates")
	}
	return nil
}

// CheckTrustAnchor reports whether cert is safe for install-ca to make a
// trusted root for a product generating with opts: a leaf, which vouches for
// nothing else, or exactly the CA [SelfSignedCertificate] generates for opts
// on this host (its shape, its common name, and its permitted DNS names equal
// to opts' names). A CA constrained to anything else is refused with
// [ErrNotTrustable], so a certificate a service account or a user wrote cannot
// get a root for another site trusted.
func CheckTrustAnchor(cert *x509.Certificate, opts CertOptions) error {
	if !cert.IsCA && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil
	}
	commonName := opts.CommonName
	if commonName == "" {
		commonName = "localhost"
	}
	if err := CheckSelfSignedShape(cert, commonName); err != nil {
		return err
	}
	if !sameFold(cert.PermittedDNSDomains, names(opts)) {
		return fmt.Errorf("%w: it is constrained to %s, not this host's %s", ErrNotTrustable,
			strings.Join(cert.PermittedDNSDomains, ", "), strings.Join(names(opts), ", "))
	}
	return nil
}

// sameFold reports whether a and b hold the same names, ignoring case and
// order.
func sameFold(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = strings.ToLower(s)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

// sameRanges reports whether cert's permitted IP ranges are exactly the
// single-host loopback ranges [SelfSignedCertificate] writes.
func sameRanges(cert *x509.Certificate) bool {
	want := hostRanges(loopbackIPs())
	if len(cert.PermittedIPRanges) != len(want) {
		return false
	}
	key := func(ip []byte, mask []byte) string { return string(ip) + "/" + string(mask) }
	have := map[string]bool{}
	for _, r := range cert.PermittedIPRanges {
		ip := r.IP
		if v4 := ip.To4(); v4 != nil && len(r.Mask) == 4 {
			ip = v4
		}
		have[key(ip, r.Mask)] = true
	}
	for _, r := range want {
		if !have[key(r.IP, r.Mask)] {
			return false
		}
	}
	return true
}
