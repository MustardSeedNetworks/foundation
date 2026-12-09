// SPDX-License-Identifier: BUSL-1.1

package truststore

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"strings"
)

// The download forms of a product's certificate. Trusting it from the
// daemon cannot work everywhere: on macOS changing System keychain trust needs
// a person to authorise it, which a LaunchDaemon cannot do; a Linux service
// account cannot touch the system bundle; and trust on the daemon's host does
// nothing for a browser on another machine. So the browser downloads the
// certificate and its own operating system installs it, with the person
// approving there. No privilege is needed on the daemon, and the certificate
// is public: it is what the TLS handshake already sends.

// MobileConfigContentType is the media type macOS opens as a configuration
// profile.
const MobileConfigContentType = "application/x-apple-aspen-config"

// CertificateContentType is the media type Windows opens in its certificate
// import wizard.
const CertificateContentType = "application/x-x509-ca-cert"

// PEM is the certificate as a PEM block, the .crt form Windows, Linux browsers
// and command-line tools import.
func PEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// MobileConfig is a macOS configuration profile holding cert as a trusted
// root (payload type com.apple.security.root). Opening it and approving it
// in System Settings, Privacy & Security, Profiles installs and trusts the
// certificate. product names the profile ("NIAC"). The identifiers derive
// from the certificate, so downloading the same certificate again replaces
// the profile rather than adding a second one.
func MobileConfig(cert *x509.Certificate, product string) []byte {
	sum := sha256.Sum256(cert.Raw)
	id := strings.ToLower(identifierPart(product))
	profileID := "com.mustardseednetworks." + id + ".trust." + hex.EncodeToString(sum[:8])
	host := cert.Subject.CommonName

	var b bytes.Buffer
	b.WriteString(xml.Header)
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0"><dict>` + "\n")
	b.WriteString("<key>PayloadContent</key><array><dict>\n")
	writeKey(&b, "PayloadCertificateFileName", id+".crt")
	b.WriteString("<key>PayloadContent</key><data>" + base64.StdEncoding.EncodeToString(cert.Raw) + "</data>\n")
	writeKey(&b, "PayloadDescription", "Trusts the certificate "+product+" generated for "+host+".")
	writeKey(&b, "PayloadDisplayName", product+" certificate ("+host+")")
	writeKey(&b, "PayloadIdentifier", profileID+".root")
	writeKey(&b, "PayloadType", "com.apple.security.root")
	writeKey(&b, "PayloadUUID", uuidFrom(sum[16:32]))
	b.WriteString("<key>PayloadVersion</key><integer>1</integer>\n")
	b.WriteString("</dict></array>\n")
	writeKey(&b, "PayloadDescription", "Lets this Mac open "+product+" on "+host+" without a security warning.")
	writeKey(&b, "PayloadDisplayName", "Trust "+product+" on "+host)
	writeKey(&b, "PayloadIdentifier", profileID)
	writeKey(&b, "PayloadType", "Configuration")
	writeKey(&b, "PayloadUUID", uuidFrom(sum[:16]))
	b.WriteString("<key>PayloadVersion</key><integer>1</integer>\n")
	b.WriteString("</dict></plist>\n")
	return b.Bytes()
}

func writeKey(b *bytes.Buffer, key, value string) {
	b.WriteString("<key>" + key + "</key><string>")
	_ = xml.EscapeText(b, []byte(value))
	b.WriteString("</string>\n")
}

// identifierPart keeps the letters and digits of a product name for a
// reverse-DNS identifier.
func identifierPart(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

// uuidFrom formats 16 bytes as an RFC 9562 version 8 UUID (custom), so the
// value is stable for a certificate and still well formed.
func uuidFrom(b []byte) string {
	u := make([]byte, 16)
	copy(u, b)
	u[6] = u[6]&0x0f | 0x80
	u[8] = u[8]&0x3f | 0x80
	h := strings.ToUpper(hex.EncodeToString(u))
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
