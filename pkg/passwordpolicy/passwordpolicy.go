// SPDX-License-Identifier: BUSL-1.1

// Package passwordpolicy decides whether a candidate password may be stored.
//
// One call, [Check], applies the fleet rules in order: a minimum length, an
// upper byte bound that matches what [password.Hash] accepts, a zxcvbn score
// floor, and, only when the product passes a [BreachChecker], a lookup in a
// known-breach corpus. The package reads no environment variables and holds no
// state. Whether the breach lookup runs is the caller's decision, and the zero
// [Context] makes no network request, so an air-gapped product cannot call out
// by accident.
//
// Composition rules (required upper case, digits, symbols) are not applied.
// They reject long passphrases that score well and accept short passwords that
// satisfy the classes and score badly; the score is the measure of strength.
//
// Rejections are typed errors with no display text. Products translate them.
package passwordpolicy

import (
	"context"
	"errors"
	"unicode/utf8"

	"github.com/trustelem/zxcvbn"

	"github.com/MustardSeedNetworks/foundation/pkg/password"
)

const (
	// MinLength is the shortest accepted password, counted in characters.
	MinLength = 12

	// MinScore is the lowest accepted zxcvbn score, "safely unguessable":
	// moderate protection against an offline attack on a slow hash.
	MinScore = 3
)

var (
	// ErrTooShort means the password has fewer than [MinLength] characters.
	ErrTooShort = errors.New("passwordpolicy: password is too short")

	// ErrTooLong means the password is longer than [password.MaxBytes], the
	// most [password.Hash] accepts.
	ErrTooLong = errors.New("passwordpolicy: password is too long")

	// ErrTooWeak means the zxcvbn score is below [MinScore].
	ErrTooWeak = errors.New("passwordpolicy: password is too easy to guess")

	// ErrBreached means the password appears in the breach corpus.
	ErrBreached = errors.New("passwordpolicy: password appears in a known breach")
)

// Rejection is the error [Check] returns when a password is refused. It wraps
// one of ErrTooShort, ErrTooLong, ErrTooWeak or ErrBreached, so callers branch
// with errors.Is and read the numbers with errors.As.
type Rejection struct {
	reason error

	// Score is the zxcvbn score, set for ErrTooWeak and ErrBreached.
	Score int

	// BreachCount is how many times the corpus has seen the password, set for
	// ErrBreached.
	BreachCount int
}

func (r *Rejection) Error() string { return r.reason.Error() }

func (r *Rejection) Unwrap() error { return r.reason }

// Strength is the zxcvbn estimate for a password.
type Strength struct {
	// Score runs from 0 (trivially guessable) to 4 (very unguessable).
	Score int

	// Guesses is zxcvbn's estimate of the guesses an attacker needs.
	Guesses float64
}

// Measure scores candidate without applying any rule, for a strength meter.
// userInputs are strings an attacker would try first, such as the username;
// a password built from them scores lower.
//
// zxcvbn's matching is superlinear in the input, so only the first
// [maxScoredRunes] runes are scored (upstream's own advice) and at most
// [maxUserInputs] inputs of [maxInputRunes] runes are used. A longer password
// is still accepted on length; its score reflects its first 100 characters.
func Measure(candidate string, userInputs []string) Strength {
	scored, inputs := bound(candidate, userInputs)
	r := zxcvbn.PasswordStrength(scored, inputs)
	return Strength{Score: r.Score, Guesses: r.Guesses}
}

const (
	maxScoredRunes = 100
	maxUserInputs  = 10
	maxInputRunes  = 64
)

// bound trims what is handed to zxcvbn.
func bound(candidate string, userInputs []string) (string, []string) {
	inputs := make([]string, 0, min(len(userInputs), maxUserInputs))
	for _, in := range userInputs[:min(len(userInputs), maxUserInputs)] {
		inputs = append(inputs, firstRunes(in, maxInputRunes))
	}
	return firstRunes(candidate, maxScoredRunes), inputs
}

func firstRunes(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

// BreachChecker reports how many times a candidate password appears in a breach corpus.
type BreachChecker interface {
	Count(ctx context.Context, candidate string) (int, error)
}

// Context carries what [Check] needs from the caller.
type Context struct {
	// UserInputs are strings that should not appear in the password: the
	// username, the host name, the product name.
	UserInputs []string

	// Breach looks the password up in a breach corpus. Nil, the default, means
	// no lookup and no network request.
	Breach BreachChecker
}

// Result describes an accepted password.
type Result struct {
	Strength

	// BreachChecked is true when a lookup ran and found nothing. It is false
	// when no checker was supplied or the lookup failed, so a caller can tell
	// "clean" from "not checked".
	BreachChecked bool

	// BreachErr is why the lookup failed. A failed lookup never rejects: an
	// unreachable third party must not lock an operator out of setting a
	// password.
	BreachErr error
}

// Check applies the policy to candidate. It returns a *[Rejection] when the
// password is refused. The [Result] is populated whenever the score was
// computed, including for a rejection by score or breach, so a caller can show
// a meter either way.
func Check(ctx context.Context, candidate string, c Context) (Result, error) {
	switch {
	case len(candidate) > password.MaxBytes:
		return Result{}, &Rejection{reason: ErrTooLong}
	case utf8.RuneCountInString(candidate) < MinLength:
		return Result{}, &Rejection{reason: ErrTooShort}
	}

	res := Result{Strength: Measure(candidate, c.UserInputs)}
	if res.Score < MinScore {
		return res, &Rejection{reason: ErrTooWeak, Score: res.Score}
	}
	if c.Breach == nil {
		return res, nil
	}

	count, err := c.Breach.Count(ctx, candidate)
	res.BreachChecked = err == nil
	res.BreachErr = err
	if res.BreachChecked && count > 0 {
		return res, &Rejection{reason: ErrBreached, Score: res.Score, BreachCount: count}
	}
	return res, nil
}
