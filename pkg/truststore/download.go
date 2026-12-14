// SPDX-License-Identifier: BUSL-1.1

package truststore

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/MustardSeedNetworks/foundation/pkg/httpserver"
)

// ErrDownloadFormat: the request named no download form this package makes.
var ErrDownloadFormat = errors.New("truststore: the download format must be macos or crt")

// Download is the product's certificate in the form one browser's operating
// system installs, ready to write. The product owns the route (public, like
// /__version: the certificate is what every TLS handshake already sends), the
// button and the install steps it shows.
type Download struct {
	Body        []byte
	ContentType string
	FileName    string
}

// NewDownload reads the certificate the product serves from certPath and
// returns it as format: "macos" for a configuration profile ([MobileConfig]),
// "crt" for the PEM file Windows and Linux browsers import ([PEM]). product
// names the profile and the file. A certificate other than the one the product
// generated for opts is refused with an error wrapping
// [httpserver.ErrNotTrustable]: an operator's CA-issued certificate is trusted
// through its CA, and making its leaf a root would trust the wrong thing.
func NewDownload(certPath string, opts httpserver.CertOptions, format, product string) (Download, error) {
	if format != "macos" && format != "crt" {
		return Download{}, fmt.Errorf("%w, not %q", ErrDownloadFormat, format)
	}
	cert, err := ValidateCertFile(certPath)
	if err != nil {
		return Download{}, err
	}
	if err = httpserver.CheckTrustAnchor(cert, opts); err != nil {
		return Download{}, err
	}
	base := strings.ToLower(identifierPart(product))
	if format == "macos" {
		return Download{Body: MobileConfig(cert, product), ContentType: MobileConfigContentType, FileName: base + ".mobileconfig"}, nil
	}
	return Download{Body: PEM(cert), ContentType: CertificateContentType, FileName: base + ".crt"}, nil
}

// Write sends d as an attachment that is never cached or sniffed.
func (d Download) Write(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", d.ContentType)
	h.Set("Content-Disposition", `attachment; filename="`+d.FileName+`"`)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(d.Body)
}
