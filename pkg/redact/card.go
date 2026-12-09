// SPDX-License-Identifier: BUSL-1.1

package redact

import (
	"regexp"
	"slices"
	"strconv"
)

// digitRun matches a maximal run of digits joined by single spaces, tabs or
// dashes. isCardNumber decides whether the run holds a card number.
var digitRun = regexp.MustCompile(`\d(?:[ \t\-]?\d)*`)

func redactCards(s string) string {
	return digitRun.ReplaceAllStringFunc(s, func(run string) string {
		if isCardNumber(run) {
			return Placeholder
		}
		return run
	})
}

const (
	cardMinDigits = 13
	cardMaxDigits = 19
)

// Unix time at 2000-01-01 and at 2^31 seconds (2038-01-19), in seconds. A bare
// digit string is read as a timestamp when its length is 10 (seconds), 13
// (milliseconds), 16 (microseconds) or 19 (nanoseconds) and the value lands in
// that span. The upper bound is not 2100 on purpose: past about 2.2e9 seconds
// the scaled values start to overlap real card ranges (Mir 2200, Mastercard
// 2221, JCB 35, Visa 4), so a wider span would exempt unseparated cards.
const (
	epochLowSeconds  = 946_684_800
	epochHighSeconds = 2_147_483_648
)

// epochScale maps a digit count to the sub-second units per second.
var epochScale = map[int]uint64{10: 1, 13: 1e3, 16: 1e6, 19: 1e9}

// isCardNumber reports whether a maximal digit run contains a payment card
// number: any window of 13-19 consecutive digits with a valid Luhn checksum.
// Every window is tried, so digits adjacent to a card (a year, an ID prefix)
// cannot hide it, and the whole run is redacted when one window passes.
//
// The only exemption is for the run as a whole: one unseparated digit string
// that is a plausible timestamp (see epochScale) and has no Luhn-valid window
// shorter than itself. Luhn alone passes one random run in ten, so without it
// about one log timestamp in ten would be redacted. A shorter window inside an
// epoch-shaped run is never exempt, so a card cannot hide behind a prefix.
func isCardNumber(run string) bool {
	digits := make([]int, 0, len(run))
	for _, r := range run {
		if r >= '0' && r <= '9' {
			digits = append(digits, int(r-'0'))
		}
	}
	for size := cardMinDigits; size < min(cardMaxDigits+1, len(digits)); size++ {
		for start := 0; start+size <= len(digits); start++ {
			if luhnValid(digits[start : start+size]) {
				return true
			}
		}
	}
	if len(digits) < cardMinDigits || len(digits) > cardMaxDigits || !luhnValid(digits) {
		return false
	}
	return len(digits) != len(run) || !isPlausibleEpoch(run)
}

func isPlausibleEpoch(run string) bool {
	scale, ok := epochScale[len(run)]
	if !ok {
		return false
	}
	value, err := strconv.ParseUint(run, 10, 64)
	if err != nil {
		return false
	}
	seconds := value / scale
	return seconds >= epochLowSeconds && seconds < epochHighSeconds
}

func luhnValid(digits []int) bool {
	sum := 0
	for i, d := range slices.Backward(digits) {
		if (len(digits)-1-i)%2 == 1 {
			d *= 2
			d = d/10 + d%10
		}
		sum += d
	}
	return sum%10 == 0
}
