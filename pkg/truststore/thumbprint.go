// SPDX-License-Identifier: BUSL-1.1

package truststore

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"strings"
)

// sha1Thumbprint is the certificate's SHA-1 hash as uppercase hex. It is an
// identifier, not a security boundary: macOS `security delete-certificate -Z`
// and Windows `certutil -delstore` select a certificate by exactly this hash
// and accept nothing stronger, so it is how an uninstall names the one
// certificate to remove. Trust itself is decided by the operator's explicit
// install, and the SHA-256 fingerprint is what is shown for verification.
func sha1Thumbprint(cert *x509.Certificate) string {
	sum := sha1.Sum(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
