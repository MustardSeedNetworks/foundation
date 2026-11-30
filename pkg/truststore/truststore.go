// SPDX-License-Identifier: BUSL-1.1

// Package truststore installs and removes a PEM-encoded X.509 certificate in
// the host operating system's root trust store, and carries the whole
// `install-ca` command behind it: locate the installed certificate, validate
// it, trust it, and tell the operator exactly what was trusted.
//
// Seed, stem and niac each carried a copy of this code. It lives here once;
// a product keeps only its policy (its name, port, per-OS install directories
// and command-line flags) and passes it in.
//
// # Trust store
//
// The implementation is intentionally small: it shells out to the platform
// utility that is already required to maintain the trust store on each
// supported OS (the same approach mkcert takes). That keeps error reporting
// under our control and avoids pulling in mkcert's command-line surface.
//
//   - macOS: `security add-trusted-cert -d -k /Library/Keychains/System.keychain`
//   - Linux (Debian/Ubuntu): `update-ca-certificates`, cert copied into
//     /usr/local/share/ca-certificates/.
//   - Linux (RHEL/Fedora): `update-ca-trust extract`, cert copied into
//     /etc/pki/ca-trust/source/anchors/.
//   - Linux (Arch): `trust extract-compat`, cert copied into
//     /etc/ca-certificates/trust-source/anchors/.
//   - Linux (openSUSE): `update-ca-certificates`, cert copied into
//     /usr/share/pki/trust/anchors/.
//   - Windows: `certutil.exe -addstore Root` against the LocalMachine ROOT
//     store. Requires an elevated shell.
//
// NSS, Firefox and Chrome per-user trust stores are out of scope: they need
// libnss3-tools and per-profile installation.
//
// On Linux the anchor file is named "<name>-root" plus the distribution's
// suffix, where name is the product name passed to [Install]. Two products
// installed on one host therefore never overwrite each other's anchor.
//
// # install-ca
//
// [InstallCA], [UninstallCA] and [PrintFingerprint] are the command bodies.
// The product's CLI builds a [CAOptions], calls one of them with os.Stdout,
// and prints a returned error to stderr. Every error says what happened, why
// and the next step. The certificate is located with the same
// [httpserver.Locator] the daemon uses to choose its certificate directory,
// so the CLI and the daemon cannot disagree about which file is "the
// certificate", whatever directory the command is run from.
package truststore

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Result describes the outcome of an Install or Uninstall call. It is
// returned even on failure so the caller can show partial progress: which
// stores were touched and which were skipped.
type Result struct {
	// Stores is the list of trust stores that were modified (or attempted).
	Stores []string
	// Skipped lists trust stores that could not be modified (missing tool,
	// unsupported distribution, etc.) along with the reason.
	Skipped []string
}

// ErrUnsupportedPlatform is returned when the host OS is not one of the
// supported targets.
var ErrUnsupportedPlatform = errors.New("trust store install is not supported on this platform")

// ErrInvalidCertificate is returned when the file at the given path is not a
// PEM-encoded X.509 certificate that the standard library can parse.
var ErrInvalidCertificate = errors.New("file is not a valid PEM-encoded X.509 certificate")

// ErrInvalidName is returned when the product name cannot be used as part of
// a file name.
var ErrInvalidName = errors.New("product name must be a plain file-name component")

// ValidateCertFile reads the file at path and confirms it contains at least
// one CERTIFICATE PEM block that crypto/x509 can parse. It returns the parsed
// leaf certificate (the first block) so callers can derive a fingerprint or
// display Subject and SAN information.
func ValidateCertFile(path string) (*x509.Certificate, error) {
	data, err := readCertFile(path)
	if err != nil {
		return nil, err
	}
	return parseCert(data)
}

// readCertFile reads path through an [os.Root] scoped to its resolved parent
// directory, so the operator-supplied path is never handed to a bare
// [os.ReadFile].
func readCertFile(path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: empty path", ErrInvalidCertificate)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	root, err := os.OpenRoot(filepath.Dir(resolved))
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(filepath.Base(resolved))
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	return data, nil
}

func parseCert(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, ErrInvalidCertificate
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCertificate, err)
	}
	return cert, nil
}

// Install adds the certificate at certPath to the host's root trust store.
// name is the product name ("seed"); on Linux it names the anchor file. The
// platform utilities usually need root, so callers run the command under sudo
// (or an elevated shell on Windows) rather than re-implementing privilege
// escalation here.
func Install(ctx context.Context, name, certPath string) (Result, error) {
	abs, err := prepare(name, certPath)
	if err != nil {
		return Result{}, err
	}
	return installPlatform(ctx, name, abs)
}

// Uninstall removes the certificate at certPath from the host's root trust
// store. Cert identity is platform-specific: macOS keys on cert data, Linux
// on the anchor file name derived from name, Windows on the serial number.
func Uninstall(ctx context.Context, name, certPath string) (Result, error) {
	abs, err := prepare(name, certPath)
	if err != nil {
		return Result{}, err
	}
	return uninstallPlatform(ctx, name, abs)
}

func prepare(name, certPath string) (string, error) {
	if err := checkName(name); err != nil {
		return "", err
	}
	if _, err := ValidateCertFile(certPath); err != nil {
		return "", err
	}
	abs, err := filepath.Abs(certPath)
	if err != nil {
		return "", fmt.Errorf("resolve cert path: %w", err)
	}
	return abs, nil
}

func checkName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	return nil
}

// trimError shortens combined-output blobs so error messages stay readable
// when surfaced to the operator.
func trimError(out []byte) string {
	s := strings.TrimSpace(string(out))
	const maxLen = 400
	if len(s) > maxLen {
		s = s[:maxLen] + "…"
	}
	return s
}
