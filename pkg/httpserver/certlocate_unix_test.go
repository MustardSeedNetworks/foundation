// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package httpserver_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/httpserver"
)

// Find judges the certificate it trusts, not everything beside it. On Windows
// the private key next to it is written for the service account alone, so an
// elevated install-ca could not open it, and a walk over the whole directory
// refused every installed service. Here a sibling Verify would refuse stands
// in for that key, and the certificate itself is still held to the rules.
func TestFindJudgesTheCertificateNotItsNeighbours(t *testing.T) {
	dir := t.TempDir()
	if _, err := httpserver.EnsureCertificate(nil, filepath.Join(dir, "server.crt"),
		filepath.Join(dir, "server.key"), httpserver.CertOptions{}); err != nil {
		t.Fatalf("EnsureCertificate: %v", err)
	}
	elsewhere := filepath.Join(t.TempDir(), "server.crt")
	if err := os.WriteFile(elsewhere, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Verify refuses every link, so a link beside the certificate is a
	// neighbour a whole-directory walk would refuse.
	if err := os.Symlink(elsewhere, filepath.Join(dir, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	locator := httpserver.Locator{EnvVar: "X_CERT_DIR", Getenv: envOf(map[string]string{"X_CERT_DIR": dir})}

	if _, err := locator.Find(); err != nil {
		t.Fatalf("a sibling of the certificate blocked Find: %v", err)
	}

	certPath := filepath.Join(dir, "server.crt")
	if err := os.Remove(certPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, certPath); err != nil {
		t.Fatal(err)
	}
	_, err := locator.Find()
	var untrusted *httpserver.UntrustedError
	if !errors.As(err, &untrusted) {
		t.Fatalf("Find() with a linked certificate = %v, want *UntrustedError", err)
	}
}
