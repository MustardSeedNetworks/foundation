// SPDX-License-Identifier: BUSL-1.1

// Package totp is RFC 6238 time-based one-time passwords. [Verifier] checks
// codes for any number of accounts whose secrets the product keeps;
// [Authenticator] is the single-account form, with the one secret kept in
// pkg/credstore.
//
// Parameters are the ones every authenticator app supports: HMAC-SHA1, six
// digits, a 30 second step, and one step of clock drift accepted either way.
// A code is good once: the last accepted step is remembered per account and a
// code from that step or an earlier one is refused, so a code seen over a
// shoulder or in a proxy log cannot be replayed inside its validity window
// (RFC 6238 §5.2).
//
// The last accepted step is in memory. A restart forgets it, which reopens the
// replay window for at most the 90 seconds a code stays valid; restarting needs
// local control of the machine, a stronger capability than a stolen code.
//
// Counting wrong codes toward a lockout is the product's job (pkg/lockout);
// this package only says whether a code is right.
package totp

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
)

const (
	digits      = 6
	period      = 30 * time.Second
	secretBytes = 32
	// skew is how many steps either side of now a code may come from.
	skew = 1
)

var (
	// ErrInvalidCode: the code is wrong, malformed, or was already used.
	ErrInvalidCode = errors.New("totp: invalid code")
	// ErrNotEnrolled: the account has no TOTP secret.
	ErrNotEnrolled = errors.New("totp: not enrolled")
	// ErrAlreadyEnrolled: the account already has a TOTP secret.
	ErrAlreadyEnrolled = errors.New("totp: already enrolled")
	// ErrNoEnrolment: no enrolment is in progress, or it expired.
	ErrNoEnrolment = errors.New("totp: no enrolment in progress")
)

var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a fresh base32 secret (256 bits, no padding).
func NewSecret() (string, error) {
	raw := make([]byte, secretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("totp: generate secret: %w", err)
	}
	return secretEncoding.EncodeToString(raw), nil
}

// ProvisioningURI is the otpauth:// URI authenticator apps import. It is the
// payload of the enrolment QR code; rendering the image is the UI's job.
func ProvisioningURI(issuer, account, secret string) string {
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(digits))
	q.Set("period", fmt.Sprint(int(period.Seconds())))
	u := url.URL{
		Scheme:   "otpauth",
		Host:     "totp",
		Path:     "/" + issuer + ":" + account,
		RawQuery: q.Encode(),
	}
	return u.String()
}

// verify checks code against secret at the given time and returns the step it
// came from. The match is by constant-time compare against every step in the
// window, so timing does not say which step was close.
func verify(secret, code string, at time.Time) (step uint64, ok bool) {
	code = strings.ReplaceAll(code, " ", "")
	unix := at.Unix()
	if len(code) != digits || unix < 0 {
		return 0, false
	}
	now := uint64(unix) / uint64(period.Seconds())
	for offset := range 2*skew + 1 {
		candidate := now + uint64(offset) - skew
		want, err := hotp.GenerateCodeCustom(secret, candidate, hotp.ValidateOpts{
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		})
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			step, ok = candidate, true // the latest matching step wins
		}
	}
	return step, ok
}
