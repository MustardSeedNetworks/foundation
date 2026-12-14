// SPDX-License-Identifier: BUSL-1.1

package truststore_test

import (
	"bytes"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/httpserver"
	"github.com/MustardSeedNetworks/foundation/pkg/truststore"
)

var anchorOpts = httpserver.CertOptions{CommonName: "probe.example", DNSNames: []string{"probe.example"}}

// writeAnchor writes the certificate the product would generate for opts.
func writeAnchor(t *testing.T, opts httpserver.CertOptions) string {
	t.Helper()
	pair, err := httpserver.SelfSignedCertificate(opts)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "server.crt")
	if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNewDownload(t *testing.T) {
	t.Parallel()
	path := writeAnchor(t, anchorOpts)
	cert, err := truststore.ValidateCertFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		format      string
		body        []byte
		contentType string
		fileName    string
	}{
		{"macos", truststore.MobileConfig(cert, "Seed Probe"), truststore.MobileConfigContentType, "seedprobe.mobileconfig"},
		{"crt", truststore.PEM(cert), truststore.CertificateContentType, "seedprobe.crt"},
	} {
		d, err := truststore.NewDownload(path, anchorOpts, tc.format, "Seed Probe")
		if err != nil {
			t.Fatalf("%s: %v", tc.format, err)
		}
		if !bytes.Equal(d.Body, tc.body) || d.ContentType != tc.contentType || d.FileName != tc.fileName {
			t.Errorf("%s: got %s %q", tc.format, d.ContentType, d.FileName)
		}
	}
}

func TestNewDownloadRefuses(t *testing.T) {
	t.Parallel()
	anchor := writeAnchor(t, anchorOpts)
	for _, tc := range []struct {
		name   string
		path   string
		opts   httpserver.CertOptions
		format string
		want   error
	}{
		{"unknown format", anchor, anchorOpts, "pfx", truststore.ErrDownloadFormat},
		{"empty format", anchor, anchorOpts, "", truststore.ErrDownloadFormat},
		{"another host's certificate", anchor, httpserver.CertOptions{CommonName: "other.example"}, "crt", httpserver.ErrNotTrustable},
		{"a certificate the product did not generate", makeFixtureCert(t), anchorOpts, "macos", httpserver.ErrNotTrustable},
	} {
		if _, err := truststore.NewDownload(tc.path, tc.opts, tc.format, "NIAC"); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
	if _, err := truststore.NewDownload(filepath.Join(t.TempDir(), "missing.crt"), anchorOpts, "crt", "NIAC"); err == nil {
		t.Error("a missing certificate file was accepted")
	}
}

func TestDownloadWrite(t *testing.T) {
	t.Parallel()
	d, err := truststore.NewDownload(writeAnchor(t, anchorOpts), anchorOpts, "crt", "NIAC")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	d.Write(rec)
	res := rec.Result()
	for header, want := range map[string]string{
		"Content-Type":           truststore.CertificateContentType,
		"Content-Disposition":    `attachment; filename="niac.crt"`,
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := res.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	if res.StatusCode != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), d.Body) {
		t.Fatalf("status %d, body %q", res.StatusCode, rec.Body.Bytes())
	}
}
