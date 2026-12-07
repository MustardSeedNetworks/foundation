// SPDX-License-Identifier: BUSL-1.1

// Windows trusts only SYSTEM and Administrators for a record, not the test
// runner's own account; see record_test.go.

//go:build !windows

package truststore

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func recordedOpts(t *testing.T) (CAOptions, string) {
	t.Helper()
	certDir := t.TempDir()
	writeServerCert(t, certDir, fixedNow.Add(time.Hour))
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	o := opts(certDir)
	o.Record = Record{Dir: filepath.Join(tmp, "trust")}
	return o, filepath.Join(certDir, "server.crt")
}

func readPEM(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A certificate file replaced after install-ca validated it is never what
// gets trusted or recorded: both use the bytes read once, and the record is
// written before the trust store changes.
func TestInstallCARecordsTheBytesItTrusts(t *testing.T) {
	t.Parallel()
	o, certPath := recordedOpts(t)
	validated := readPEM(t, certPath)
	var trusted, recordedAtTrust []byte
	b := backend{
		install: func(_ context.Context, _ string, cd certData) (Result, error) {
			writeServerCert(t, filepath.Dir(certPath), fixedNow.Add(time.Hour))
			trusted = cd.pem
			recordedAtTrust, _, _, _ = o.Record.Read(acceptAny)
			return Result{}, nil
		},
		uninstall: func(context.Context, string, certData) (Result, error) {
			t.Fatal("nothing was recorded, so nothing should be untrusted")
			return Result{}, nil
		},
		trusted: func(context.Context, string, string) ([]certData, error) { return nil, nil },
	}
	if err := installCA(t.Context(), &bytes.Buffer{}, o, b, func() time.Time { return fixedNow }); err != nil {
		t.Fatal(err)
	}
	recorded, _, found, err := o.Record.Read(acceptAny)
	if err != nil || !found {
		t.Fatalf("record after install: found %v, %v", found, err)
	}
	if bytes.Equal(readPEM(t, certPath), validated) {
		t.Fatal("the test did not swap the certificate file")
	}
	for name, got := range map[string][]byte{"trusted": trusted, "recorded at trust": recordedAtTrust, "recorded": recorded} {
		if !bytes.Equal(got, validated) {
			t.Errorf("%s bytes are not the validated certificate", name)
		}
	}
}

func TestInstallCAReplacesTheRecordedRoot(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		previous      func(t *testing.T, o CAOptions, current []byte) []byte
		wantUntrusted bool
	}{
		"first install": {previous: func(*testing.T, CAOptions, []byte) []byte { return nil }},
		"same certificate again": {previous: func(_ *testing.T, _ CAOptions, current []byte) []byte {
			return current
		}},
		"a replaced certificate": {previous: func(t *testing.T, _ CAOptions, _ []byte) []byte {
			dir := t.TempDir()
			writeServerCert(t, dir, fixedNow.Add(time.Hour))
			return readPEM(t, filepath.Join(dir, "server.crt"))
		}, wantUntrusted: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o, certPath := recordedOpts(t)
			current := readPEM(t, certPath)
			prev := tt.previous(t, o, current)
			if prev != nil {
				if err := o.Record.Write(prev); err != nil {
					t.Fatal(err)
				}
			}
			fb := &fakeBackend{}
			if err := installCA(t.Context(), &bytes.Buffer{}, o, fb.backend(), func() time.Time { return fixedNow }); err != nil {
				t.Fatal(err)
			}
			if got := len(fb.uninstalled) == 1; got != tt.wantUntrusted {
				t.Fatalf("untrusted %v, want one untrust: %v", fb.uninstalled, tt.wantUntrusted)
			}
			if tt.wantUntrusted && fb.uninstalled[0] != "seed "+fingerprintOf(t, prev) {
				t.Fatalf("untrusted %v, want the previously recorded root", fb.uninstalled)
			}
			if recorded, _, _, _ := o.Record.Read(acceptAny); !bytes.Equal(recorded, current) {
				t.Fatal("the record does not hold the newly trusted certificate")
			}
		})
	}
}

// A record that is not the product's certificate stops both directions:
// install would orphan the root it names, and uninstall must never remove a
// certificate a record it cannot vouch for points at.
func TestRecordedInstallAndUninstallRefuseAForeignRecord(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"install", "uninstall"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			o, _ := recordedOpts(t)
			if err := o.Record.Write(readPEM(t, makeForeignCert(t))); err != nil {
				t.Fatal(err)
			}
			fb := &fakeBackend{}
			var err error
			if op == "install" {
				err = installCA(t.Context(), &bytes.Buffer{}, o, fb.backend(), func() time.Time { return fixedNow })
			} else {
				err = uninstallCA(t.Context(), &bytes.Buffer{}, o, fb.backend())
			}
			if !errors.Is(err, ErrRecordRefused) || len(fb.installed)+len(fb.uninstalled) != 0 {
				t.Fatalf("err = %v, installs %v, uninstalls %v; want ErrRecordRefused and no change",
					err, fb.installed, fb.uninstalled)
			}
		})
	}
}

// Uninstall removes the recorded root, not the certificate the daemon serves
// now, and with no record it removes nothing.
func TestUninstallCARemovesOnlyTheRecordedRoot(t *testing.T) {
	t.Parallel()
	o, certPath := recordedOpts(t)
	fb := &fakeBackend{}
	if err := uninstallCA(t.Context(), &bytes.Buffer{}, o, fb.backend()); err != nil || len(fb.uninstalled) != 0 {
		t.Fatalf("uninstall with no record: %v, untrusted %v", err, fb.uninstalled)
	}

	recorded := readPEM(t, certPath)
	if err := o.Record.Write(recorded); err != nil {
		t.Fatal(err)
	}
	writeServerCert(t, filepath.Dir(certPath), fixedNow.Add(time.Hour))
	if err := uninstallCA(t.Context(), &bytes.Buffer{}, o, fb.backend()); err != nil {
		t.Fatal(err)
	}
	if len(fb.uninstalled) != 1 || fb.uninstalled[0] != "seed "+fingerprintOf(t, recorded) {
		t.Fatalf("untrusted %v, want only the recorded root", fb.uninstalled)
	}
	if _, _, found, _ := o.Record.Read(acceptAny); found {
		t.Fatal("the record survived uninstall")
	}
}

func acceptAny(*x509.Certificate) error { return nil }

func fingerprintOf(t *testing.T, data []byte) string {
	t.Helper()
	cd, err := parseCert(data)
	if err != nil {
		t.Fatal(err)
	}
	return Fingerprint(cd.cert)
}

// makeForeignCert writes a parseable certificate that is not one the product
// generates.
func makeForeignCert(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "someone else"},
		NotBefore: fixedNow.Add(-time.Hour), NotAfter: fixedNow.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "foreign.crt")
	if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// oldShapeCert is a self-signed CA of the kind releases before v0.29.2
// generated: the product's name, no name constraints.
func oldShapeCert(t *testing.T, commonName string, selfSigned bool) certData {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: commonName},
		NotBefore: fixedNow.Add(-time.Hour), NotAfter: fixedNow.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	signer := key
	if !selfSigned {
		if signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cd, err := parseCert(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	return cd
}

// With no record, a root an install-ca from before records trusted is
// removed if the product could have generated it, whatever its shape; a
// certificate it could not have generated is never touched.
func TestUnrecordedRootsAreCleanedUp(t *testing.T) {
	t.Parallel()
	const productCN = "The Seed Self-Signed"
	tests := []struct {
		name        string
		op          string
		store       func(t *testing.T, current certData) []certData
		noCN        bool
		wantRemoved int
	}{
		{"uninstall removes an old-shape root", "uninstall",
			func(t *testing.T, _ certData) []certData { return []certData{oldShapeCert(t, productCN, true)} }, false, 1},
		{"uninstall removes the served certificate", "uninstall",
			func(_ *testing.T, current certData) []certData { return []certData{current} }, false, 1},
		{"install replaces an old-shape root", "install",
			func(t *testing.T, _ certData) []certData { return []certData{oldShapeCert(t, productCN, true)} }, false, 1},
		{"install keeps the certificate it is trusting", "install",
			func(_ *testing.T, current certData) []certData { return []certData{current} }, false, 0},
		{"another product's root", "uninstall",
			func(t *testing.T, _ certData) []certData { return []certData{oldShapeCert(t, "stemd", true)} }, false, 0},
		{"the product's name, signed by someone else", "uninstall",
			func(t *testing.T, _ certData) []certData { return []certData{oldShapeCert(t, productCN, false)} }, false, 0},
		{"a product without its own name", "uninstall",
			func(t *testing.T, _ certData) []certData { return []certData{oldShapeCert(t, "localhost", true)} }, true, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o, certPath := recordedOpts(t)
			if tt.noCN {
				o.Cert.CommonName = ""
			}
			current, err := loadCert(certPath)
			if err != nil {
				t.Fatal(err)
			}
			fb := &fakeBackend{store: tt.store(t, current)}
			if tt.op == "install" {
				err = installCA(t.Context(), &bytes.Buffer{}, o, fb.backend(), func() time.Time { return fixedNow })
			} else {
				err = uninstallCA(t.Context(), &bytes.Buffer{}, o, fb.backend())
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(fb.uninstalled) != tt.wantRemoved {
				t.Fatalf("untrusted %v, want %d", fb.uninstalled, tt.wantRemoved)
			}
			for _, cd := range fb.store {
				removed := slices.Contains(fb.uninstalled, "seed "+Fingerprint(cd.cert))
				if removed != (tt.wantRemoved > 0) {
					t.Errorf("certificate %s removed = %v", cd.cert.Subject.CommonName, removed)
				}
			}
		})
	}
}

func TestParseListed(t *testing.T) {
	t.Parallel()
	own := oldShapeCert(t, "The Seed Self-Signed", true)
	other := oldShapeCert(t, "stemd", true)
	b64 := func(cd certData) string { return base64.StdEncoding.EncodeToString(cd.cert.Raw) }
	out := []byte("noise\r\ncert=" + b64(own) + "\r\ncert=" + b64(other) + "\ncert=!!notbase64\ncert=Zm9v\n")
	got := parseListed(out, "The Seed Self-Signed")
	if len(got) != 1 || !got[0].cert.Equal(own.cert) {
		t.Fatalf("parseListed = %d certificates, want only the named one", len(got))
	}
}

// The common name travels in the environment, never into the script, so a
// name with quotes or `$(...)` cannot change what PowerShell runs.
func TestPowershellListCmd(t *testing.T) {
	t.Parallel()
	const name = `x'; Remove-Item C:\ -Recurse; '$(evil)`
	args, env := powershellListCmd(name)
	if args[len(args)-1] != listScript || strings.Contains(strings.Join(args, " "), name) {
		t.Errorf("argv must be the constant script: %q", args)
	}
	if want := []string{"TRUSTSTORE_CN=" + name}; !slices.Equal(env, want) {
		t.Errorf("env = %q, want %q", env, want)
	}
	if !strings.Contains(listScript, "-ceq $want") {
		t.Error("the script must compare the name exactly")
	}
}
