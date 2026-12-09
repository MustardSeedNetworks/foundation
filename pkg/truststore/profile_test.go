// SPDX-License-Identifier: BUSL-1.1

package truststore_test

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/truststore"
)

func TestPEMRoundTrips(t *testing.T) {
	t.Parallel()
	cert, err := truststore.ValidateCertFile(makeFixtureCert(t))
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(truststore.PEM(cert))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || !bytes.Equal(block.Bytes, cert.Raw) {
		t.Fatalf("PEM does not hold exactly the certificate: %+v", block)
	}
}

func TestMobileConfig(t *testing.T) {
	t.Parallel()
	cert, err := truststore.ValidateCertFile(makeFixtureCert(t))
	if err != nil {
		t.Fatal(err)
	}
	profile := truststore.MobileConfig(cert, "NIAC & <friends>")

	// Well-formed XML, with the product name escaped rather than injected.
	dec := xml.NewDecoder(bytes.NewReader(profile))
	dec.Strict = true
	for {
		if _, err := dec.Token(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("profile is not well-formed XML: %v\n%s", err, profile)
		}
	}
	text := string(profile)
	for _, want := range []string{
		"<string>com.apple.security.root</string>",
		"<string>Configuration</string>",
		"<data>" + base64.StdEncoding.EncodeToString(cert.Raw) + "</data>",
		"NIAC &amp; &lt;friends&gt;",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("profile lacks %q", want)
		}
	}
	if !bytes.Equal(profile, truststore.MobileConfig(cert, "NIAC & <friends>")) {
		t.Error("the same certificate must give the same profile, so a second download replaces the first")
	}

	if runtime.GOOS != "darwin" {
		return
	}
	path := filepath.Join(t.TempDir(), "trust.mobileconfig")
	if err := os.WriteFile(path, profile, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "plutil", "-lint", path).CombinedOutput(); err != nil {
		t.Fatalf("plutil -lint: %v: %s", err, out)
	}
}
