// SPDX-License-Identifier: BUSL-1.1

package totp

import (
	"math"
	"net/url"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
)

// rfcKey is the RFC 4226/6238 test key "12345678901234567890" in base32.
var rfcKey = secretEncoding.EncodeToString([]byte("12345678901234567890"))

// at returns a time inside the given step.
func at(step uint64) time.Time {
	if step > math.MaxInt32 {
		panic("test step out of range")
	}
	return time.Unix(int64(step)*30+5, 0)
}

func TestVerify_RFCVectors(t *testing.T) {
	t.Parallel()
	// RFC 4226 appendix D: HOTP values for counters 0..9, which are the TOTP
	// codes of steps 0..9. RFC 6238 appendix B (SHA-1, T=59 and T=1111111109)
	// gives 94287082 and 07081804, whose last six digits are below.
	tests := []struct {
		step uint64
		code string
	}{
		{0, "755224"}, {1, "287082"}, {2, "359152"}, {3, "969429"}, {4, "338314"},
		{5, "254676"}, {6, "287922"}, {7, "162583"}, {8, "399871"}, {9, "520489"},
		{37037036, "081804"},
	}
	for _, tt := range tests {
		got, ok := verify(rfcKey, tt.code, at(tt.step))
		if !ok || got != tt.step {
			t.Errorf("step %d code %s: got step %d ok=%v", tt.step, tt.code, got, ok)
		}
	}
}

func TestVerify_Window(t *testing.T) {
	t.Parallel()
	const now = 1000
	codeFor := func(step uint64) string {
		code, err := hotp.GenerateCodeCustom(rfcKey, step, hotp.ValidateOpts{
			Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
		})
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	tests := []struct {
		name string
		step uint64
		ok   bool
	}{
		{"two steps early", now - 2, false},
		{"one step early", now - 1, true},
		{"current step", now, true},
		{"one step late", now + 1, true},
		{"two steps late", now + 2, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			step, ok := verify(rfcKey, codeFor(tt.step), at(now))
			if ok != tt.ok || (ok && step != tt.step) {
				t.Fatalf("step %d at %d: got step %d ok=%v", tt.step, now, step, ok)
			}
		})
	}
}

func TestVerify_RejectsMalformedInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, secret, code string
	}{
		{"empty code", rfcKey, ""},
		{"five digits", rfcKey, "28708"},
		{"seven digits", rfcKey, "2870820"},
		{"letters", rfcKey, "28708a"},
		{"empty secret", "", "287082"},
		{"not base32", "!!!!", "287082"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, ok := verify(tt.secret, tt.code, at(1)); ok {
				t.Fatal("accepted")
			}
		})
	}
	if _, ok := verify(rfcKey, "287 082", at(1)); !ok {
		t.Error("a code typed with a space was refused")
	}
	if _, ok := verify(rfcKey, "287082", time.Unix(-100, 0)); ok {
		t.Error("a time before 1970 was accepted")
	}
}

func TestNewSecret(t *testing.T) {
	t.Parallel()
	a, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two secrets are equal")
	}
	raw, err := secretEncoding.DecodeString(a)
	if err != nil || len(raw) != secretBytes {
		t.Fatalf("secret is not %d base32 bytes: %v", secretBytes, err)
	}
}

func TestProvisioningURI(t *testing.T) {
	t.Parallel()
	got := ProvisioningURI("Stem Reflector", "ops@example.net", rfcKey)
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" {
		t.Errorf("scheme/host = %s/%s", u.Scheme, u.Host)
	}
	if want := "/Stem Reflector:ops@example.net"; u.Path != want {
		t.Errorf("label = %q, want %q", u.Path, want)
	}
	q := u.Query()
	for k, want := range map[string]string{
		"secret": rfcKey, "issuer": "Stem Reflector", "algorithm": "SHA1", "digits": "6", "period": "30",
	} {
		if q.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, q.Get(k), want)
		}
	}
}
