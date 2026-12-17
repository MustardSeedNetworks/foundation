// SPDX-License-Identifier: BUSL-1.1

package httpserver

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
)

// ErrNotTrustable marks a certificate that is not safe to make a trusted root:
// anything but exactly the CA [SelfSignedCertificate] generates.
var ErrNotTrustable = errors.New("certificate is not safe to trust as a root")

// generatedExtensions are the only extensions [SelfSignedCertificate] writes:
// key usage, extended key usage, basic constraints, subject alternative name,
// name constraints, and the key identifiers crypto/x509 adds. Anything else
// (a Netscape cert type, a policy, an unknown critical extension) is a
// certificate this package did not make.
var generatedExtensions = []asn1.ObjectIdentifier{
	{2, 5, 29, 15}, // keyUsage
	{2, 5, 29, 37}, // extKeyUsage
	{2, 5, 29, 19}, // basicConstraints
	{2, 5, 29, 17}, // subjectAltName
	{2, 5, 29, 30}, // nameConstraints
	{2, 5, 29, 14}, // subjectKeyIdentifier
	{2, 5, 29, 35}, // authorityKeyIdentifier
}

// CheckSelfSignedShape reports whether cert has exactly the shape
// [SelfSignedCertificate] generates, whatever host it was generated on: an
// X.509 v3 CA with valid basic constraints and a zero path length; critical
// name constraints whose permitted DNS names are exactly its own DNS SANs
// (non-empty) and whose permitted IP ranges are exactly the single-host ranges
// of its own IP SANs, which include both loopback addresses, with no excluded
// subtrees and no email or URI constraints; key usage digital signature and cert sign; server
// authentication only; no extension outside the set it writes; and, when
// commonName is not empty, that subject. Anything else wraps [ErrNotTrustable].
//
// It does not compare the names with this host's, so a record of a
// certificate generated under an earlier hostname is still recognised as the
// product's own: use it before removing trust, and [CheckTrustAnchor] before
// adding it.
func CheckSelfSignedShape(cert *x509.Certificate, commonName string) error {
	refuse := func(why string) error { return fmt.Errorf("%w: %s", ErrNotTrustable, why) }
	switch {
	case commonName != "" && cert.Subject.CommonName != commonName:
		return refuse(fmt.Sprintf("its subject is %q, not %q", cert.Subject.CommonName, commonName))
	case cert.Version != 3:
		return refuse(fmt.Sprintf("it is an X.509 v%d certificate, not v3", cert.Version))
	case !cert.BasicConstraintsValid || !cert.IsCA:
		return refuse("it is not a CA with valid basic constraints")
	case !cert.MaxPathLenZero || cert.MaxPathLen != 0:
		return refuse("its path length is not zero")
	case cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign:
		return refuse("its key usage is not digital signature and cert sign")
	case !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) || len(cert.UnknownExtKeyUsage) > 0:
		return refuse("its extended key usage is not server authentication alone")
	case !cert.PermittedDNSDomainsCritical:
		return refuse("it has no critical name constraints")
	case len(cert.PermittedDNSDomains) == 0 || !sameFold(cert.PermittedDNSDomains, cert.DNSNames):
		return refuse("its permitted DNS names are not exactly its own names")
	case !coversLoopback(cert):
		return refuse("it does not name both loopback addresses")
	case !sameRanges(cert):
		return refuse("its permitted IP ranges are not exactly its own addresses")
	case len(cert.ExcludedDNSDomains)+len(cert.ExcludedIPRanges)+len(cert.ExcludedEmailAddresses)+
		len(cert.ExcludedURIDomains)+len(cert.PermittedEmailAddresses)+len(cert.PermittedURIDomains)+
		len(cert.EmailAddresses)+len(cert.URIs) > 0:
		return refuse("it carries names or constraints of a kind this package never generates")
	}
	for _, ext := range cert.Extensions {
		if !slices.ContainsFunc(generatedExtensions, ext.Id.Equal) {
			return refuse(fmt.Sprintf("it carries extension %s, which this package never writes", ext.Id))
		}
	}
	return nil
}

// CheckTrustAnchor reports whether cert is exactly the CA [SelfSignedCertificate]
// generates for opts on this host: its shape ([CheckSelfSignedShape]), opts'
// common name, DNS names equal to opts' names, and IP addresses equal to
// loopback plus opts' addresses. It is the only certificate
// install-ca makes a trusted root; anything else, a leaf included, wraps
// [ErrNotTrustable].
func CheckTrustAnchor(cert *x509.Certificate, opts CertOptions) error {
	commonName := opts.CommonName
	if commonName == "" {
		commonName = "localhost"
	}
	if err := CheckSelfSignedShape(cert, commonName); err != nil {
		return err
	}
	if !sameFold(cert.DNSNames, names(opts)) {
		return fmt.Errorf("%w: it names %s, not this host's %s", ErrNotTrustable,
			strings.Join(cert.DNSNames, ", "), strings.Join(names(opts), ", "))
	}
	ips, err := ipAddresses(opts)
	if err != nil {
		return err
	}
	if !sameAddresses(cert.IPAddresses, ips) {
		return fmt.Errorf("%w: it names addresses %v, not this host's %v", ErrNotTrustable, cert.IPAddresses, ips)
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
// single-host ranges of its own IP SANs, as [SelfSignedCertificate] writes.
func sameRanges(cert *x509.Certificate) bool {
	have := map[string]bool{}
	for _, r := range cert.PermittedIPRanges {
		ip := r.IP
		if v4 := ip.To4(); v4 != nil && len(r.Mask) == net.IPv4len {
			ip = v4
		}
		have[string(ip)+"/"+string(r.Mask)] = true
	}
	want := map[string]bool{}
	for _, r := range hostRanges(cert.IPAddresses) {
		want[string(r.IP)+"/"+string(r.Mask)] = true
	}
	return len(cert.PermittedIPRanges) == len(have) && maps.Equal(have, want)
}

func coversLoopback(cert *x509.Certificate) bool {
	for _, loopback := range loopbackIPs() {
		if !slices.ContainsFunc(cert.IPAddresses, loopback.Equal) {
			return false
		}
	}
	return true
}

// sameAddresses reports whether a and b hold the same addresses, ignoring
// order, repetition and IPv4 encoding.
func sameAddresses(a, b []net.IP) bool {
	set := func(in []net.IP) map[string]bool {
		out := map[string]bool{}
		for _, ip := range in {
			out[ip.To16().String()] = true
		}
		return out
	}
	return maps.Equal(set(a), set(b))
}
