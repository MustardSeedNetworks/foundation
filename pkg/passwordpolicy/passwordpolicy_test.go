// SPDX-License-Identifier: BUSL-1.1

package passwordpolicy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/MustardSeedNetworks/foundation/pkg/password"
)

const strong = "correct horse battery staple 7"

type fakeBreach struct {
	count int
	err   error
	calls int
}

func (f *fakeBreach) Count(context.Context, string) (int, error) {
	f.calls++
	return f.count, f.err
}

func TestCheckRejections(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		pw   string
		in   Context
		want error
	}{
		{"empty", "", Context{}, ErrTooShort},
		{"eleven characters", "xK9#mQ2$vL7", Context{}, ErrTooShort},
		{"eleven multibyte characters", strings.Repeat("é", 11), Context{}, ErrTooShort},
		{"too long", strings.Repeat("aB3$", password.MaxBytes/4+1), Context{}, ErrTooLong},
		{"common long password", "passwordpassword", Context{}, ErrTooWeak},
		{"keyboard walk", "qwertyuiop1234", Context{}, ErrTooWeak},
		{"built from username", "jsmith-jsmith-1", Context{UserInputs: []string{"jsmith"}}, ErrTooWeak},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Check(t.Context(), tc.pw, tc.in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Check error = %v, want %v", err, tc.want)
			}
			var rej *Rejection
			if !errors.As(err, &rej) {
				t.Fatalf("error %T is not a *Rejection", err)
			}
		})
	}
}

func TestCheckAcceptsLongPassphraseWithoutClasses(t *testing.T) {
	t.Parallel()
	res, err := Check(t.Context(), "violet harbor lantern quiet river", Context{})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.Score < MinScore {
		t.Fatalf("score = %d, want >= %d", res.Score, MinScore)
	}
	if res.BreachChecked || res.BreachErr != nil {
		t.Fatalf("no checker supplied, but BreachChecked=%v BreachErr=%v", res.BreachChecked, res.BreachErr)
	}
}

func TestMeasurePenalisesUserInputs(t *testing.T) {
	t.Parallel()
	const pw = "mustardseed-gateway-17"
	without := Measure(pw, nil)
	with := Measure(pw, []string{"mustardseed", "gateway"})
	if with.Guesses >= without.Guesses {
		t.Fatalf("guesses with inputs = %g, without = %g, want fewer", with.Guesses, without.Guesses)
	}
}

func TestCheckBreach(t *testing.T) {
	t.Parallel()
	boom := errors.New("network down")
	tests := []struct {
		name        string
		breach      *fakeBreach
		wantErr     error
		wantChecked bool
		wantBreach  error
		wantCount   int
	}{
		{"clean", &fakeBreach{}, nil, true, nil, 0},
		{"breached", &fakeBreach{count: 42}, ErrBreached, true, nil, 42},
		{"lookup fails open and says so", &fakeBreach{err: boom}, nil, false, boom, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, err := Check(t.Context(), strong, Context{Breach: tc.breach})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Check error = %v, want %v", err, tc.wantErr)
			}
			if res.BreachChecked != tc.wantChecked {
				t.Errorf("BreachChecked = %v, want %v", res.BreachChecked, tc.wantChecked)
			}
			if !errors.Is(res.BreachErr, tc.wantBreach) {
				t.Errorf("BreachErr = %v, want %v", res.BreachErr, tc.wantBreach)
			}
			var rej *Rejection
			if errors.As(err, &rej) && rej.BreachCount != tc.wantCount {
				t.Errorf("BreachCount = %d, want %d", rej.BreachCount, tc.wantCount)
			}
			if tc.breach.calls != 1 {
				t.Errorf("checker called %d times, want 1", tc.breach.calls)
			}
		})
	}
}

func TestCheckSkipsBreachWhenAlreadyRejected(t *testing.T) {
	t.Parallel()
	b := &fakeBreach{count: 1}
	for _, pw := range []string{"short", "passwordpassword"} {
		if _, err := Check(t.Context(), pw, Context{Breach: b}); err == nil {
			t.Fatalf("%q accepted", pw)
		}
	}
	if b.calls != 0 {
		t.Fatalf("a rejected password was sent to the checker %d times", b.calls)
	}
}

func TestBoundLimitsWhatZxcvbnSees(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("é", password.MaxBytes/2)
	manyInputs := make([]string, 50)
	for i := range manyInputs {
		manyInputs[i] = strings.Repeat("ü", 500)
	}

	scored, inputs := bound(long, manyInputs)
	if got := utf8.RuneCountInString(scored); got != maxScoredRunes {
		t.Errorf("scored %d runes, want %d", got, maxScoredRunes)
	}
	if len(inputs) != maxUserInputs {
		t.Errorf("%d inputs, want %d", len(inputs), maxUserInputs)
	}
	for _, in := range inputs {
		if got := utf8.RuneCountInString(in); got != maxInputRunes {
			t.Errorf("input of %d runes, want %d", got, maxInputRunes)
		}
	}

	short, few := bound("short", []string{"a"})
	if short != "short" || len(few) != 1 || few[0] != "a" {
		t.Errorf("bound changed small input: %q %q", short, few)
	}
}

func TestMaxLengthPasswordIsAcceptedOnLength(t *testing.T) {
	t.Parallel()
	pw := strings.Repeat("violet harbor lantern quiet river ", 31)[:password.MaxBytes]
	manyInputs := make([]string, 50)
	for i := range manyInputs {
		manyInputs[i] = strings.Repeat("x", 500)
	}
	if _, err := Check(t.Context(), pw, Context{UserInputs: manyInputs}); errors.Is(err, ErrTooLong) {
		t.Fatalf("a %d-byte password was refused as too long", len(pw))
	}
}
