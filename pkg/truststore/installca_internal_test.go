// SPDX-License-Identifier: BUSL-1.1

package truststore

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/httpserver"
)

var fixedNow = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// writeServerCert writes a self-signed certificate as <dir>/server.crt.
func writeServerCert(t *testing.T, dir string, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "The Seed Self-Signed"},
		NotBefore:             fixedNow.Add(-time.Hour),
		NotAfter:              notAfter,
		DNSNames:              []string{"localhost", "seed.local"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, httpserver.DefaultCertFileName), data, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

type fakeBackend struct {
	installed   []string
	uninstalled []string
	err         error
}

func (f *fakeBackend) backend() backend {
	return backend{
		install: func(_ context.Context, name, path string) (Result, error) {
			f.installed = append(f.installed, name+" "+path)
			return Result{Stores: []string{"Fake store"}}, f.err
		},
		uninstall: func(_ context.Context, name, path string) (Result, error) {
			f.uninstalled = append(f.uninstalled, name+" "+path)
			return Result{Stores: []string{"Fake store"}}, f.err
		},
	}
}

func opts(dir string) CAOptions {
	return CAOptions{
		Product:   "seed",
		Locator:   httpserver.Locator{Dir: dir, Getenv: func(string) string { return "" }},
		StartHint: "`seed web`",
		Port:      8443,
	}
}

func TestInstallCA_Summary(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert := writeServerCert(t, dir, fixedNow.Add(24*time.Hour))
	fb := &fakeBackend{}
	var out bytes.Buffer

	if err := installCA(t.Context(), &out, opts(dir), fb.backend(), func() time.Time { return fixedNow }); err != nil {
		t.Fatalf("installCA: %v", err)
	}
	wantPath := filepath.Join(dir, "server.crt")
	if len(fb.installed) != 1 || fb.installed[0] != "seed "+wantPath {
		t.Fatalf("installed = %q, want one call for seed %s", fb.installed, wantPath)
	}
	for _, want := range []string{
		wantPath,
		"The Seed Self-Signed",
		"localhost, seed.local, 127.0.0.1",
		Fingerprint(cert),
		"Fake store",
		"https://localhost:8443/__version",
		"tlsFingerprint",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("summary missing %q:\n%s", want, out.String())
		}
	}
}

func TestInstallCA_Errors(t *testing.T) {
	t.Parallel()
	missing := t.TempDir()
	expired := t.TempDir()
	writeServerCert(t, expired, fixedNow.Add(-time.Hour))
	garbage := t.TempDir()
	if err := os.WriteFile(filepath.Join(garbage, "server.crt"), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	good := t.TempDir()
	writeServerCert(t, good, fixedNow.Add(time.Hour))

	tests := []struct {
		name      string
		opts      CAOptions
		backend   error
		wantIn    []string
		wantCalls int
	}{
		{
			name:   "missing names the path, the cause and the next step",
			opts:   opts(missing),
			wantIn: []string{filepath.Join(missing, "server.crt"), "has not generated one", "start `seed web` once", "--cert", "sudo drops environment"},
		},
		{
			name:   "expired",
			opts:   opts(expired),
			wantIn: []string{"expired on 2026-11-30", "Next:", "start `seed web`"},
		},
		{
			name:   "not a certificate",
			opts:   opts(garbage),
			wantIn: []string{"cannot use", "not a valid PEM", "Next: pass --cert"},
		},
		{
			name:      "backend failure shows the cause",
			opts:      opts(good),
			backend:   errors.New("security add-trusted-cert: boom"),
			wantIn:    []string{"trusting the certificate failed", "boom", "Next:"},
			wantCalls: 1,
		},
		{
			name:      "unsupported platform",
			opts:      opts(good),
			backend:   ErrUnsupportedPlatform,
			wantIn:    []string{"no trust-store support", "by hand"},
			wantCalls: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fb := &fakeBackend{err: tt.backend}
			var out bytes.Buffer
			err := installCA(t.Context(), &out, tt.opts, fb.backend(), func() time.Time { return fixedNow })
			if err == nil {
				t.Fatal("installCA = nil, want an error")
			}
			for _, want := range tt.wantIn {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error missing %q:\n%s", want, err)
				}
			}
			if out.Len() != 0 {
				t.Errorf("a failure wrote to the success writer: %q", out.String())
			}
			if len(fb.installed) != tt.wantCalls {
				t.Errorf("backend calls = %d, want %d", len(fb.installed), tt.wantCalls)
			}
		})
	}
}

func TestInstallCA_NotFoundListsEveryCandidate(t *testing.T) {
	t.Parallel()
	a, b := t.TempDir(), t.TempDir()
	o := opts("")
	o.Locator.Candidates = []string{a, b}
	err := installCA(t.Context(), &bytes.Buffer{}, o, (&fakeBackend{}).backend(), time.Now)
	for _, dir := range []string{a, b} {
		if err == nil || !strings.Contains(err.Error(), filepath.Join(dir, "server.crt")) {
			t.Errorf("error does not name %s: %v", dir, err)
		}
	}
}

func TestUninstallCA(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeServerCert(t, dir, fixedNow.Add(time.Hour))
	fb := &fakeBackend{}
	var out bytes.Buffer
	if err := uninstallCA(t.Context(), &out, opts(dir), fb.backend()); err != nil {
		t.Fatalf("uninstallCA: %v", err)
	}
	if len(fb.uninstalled) != 1 || len(fb.installed) != 0 {
		t.Errorf("calls: uninstalled=%q installed=%q", fb.uninstalled, fb.installed)
	}
	if !strings.Contains(out.String(), "Removed") || !strings.Contains(out.String(), "Fake store") {
		t.Errorf("summary = %q", out.String())
	}

	fb = &fakeBackend{err: errors.New("denied")}
	if err := uninstallCA(t.Context(), &bytes.Buffer{}, opts(dir), fb.backend()); err == nil ||
		!strings.Contains(err.Error(), "removing the certificate from the trust store failed") {
		t.Errorf("error = %v", err)
	}
}

func TestPrintFingerprint(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert := writeServerCert(t, dir, fixedNow.Add(time.Hour))
	var out bytes.Buffer
	if err := PrintFingerprint(&out, opts(dir)); err != nil {
		t.Fatalf("PrintFingerprint: %v", err)
	}
	if got, want := out.String(), Fingerprint(cert)+"\n"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
	if err := PrintFingerprint(&out, opts(t.TempDir())); err == nil {
		t.Error("PrintFingerprint with no certificate = nil, want an error")
	}
}

func TestFingerprintFormat(t *testing.T) {
	t.Parallel()
	cert := writeServerCert(t, t.TempDir(), fixedNow.Add(time.Hour))
	fp := Fingerprint(cert)
	parts := strings.Split(fp, ":")
	if len(parts) != 32 || fp != strings.ToUpper(fp) {
		t.Errorf("fingerprint %q is not 32 uppercase colon-separated bytes", fp)
	}
}

func TestNeedsElevation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		goos string
		euid int
		err  error
		want bool
	}{
		{"permission error as root", "linux", 0, fs.ErrPermission, true},
		{"any failure as non-root unix", "darwin", 501, errors.New("security: SecTrustSettingsSetTrustSettings"), true},
		{"non-permission failure as root", "linux", 0, errors.New("update-ca-certificates: exit 1"), false},
		{"windows access denied", "windows", -1, errors.New("certutil -addstore Root: Access is denied. 0x5"), true},
		{"windows other failure", "windows", -1, errors.New("certutil: file not found"), false},
		{"windows euid is not consulted", "windows", 0, errors.New("certutil: file not found"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := needsElevation(tt.goos, tt.euid, tt.err); got != tt.want {
				t.Errorf("needsElevation = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestElevationHint(t *testing.T) {
	t.Parallel()
	if got := elevationHint("linux", "seed"); !strings.Contains(got, "sudo seed install-ca") {
		t.Errorf("unix hint = %q", got)
	}
	if got := elevationHint("windows", "seed"); !strings.Contains(got, "elevated prompt") || strings.Contains(got, "sudo") {
		t.Errorf("windows hint = %q", got)
	}
}
