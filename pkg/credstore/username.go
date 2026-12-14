// SPDX-License-Identifier: BUSL-1.1

package credstore

import (
	"errors"
	"unicode"
	"unicode/utf8"
)

// MaxUsernameRunes is the longest username ValidateUsername accepts.
const MaxUsernameRunes = 64

// ErrUsername means a username chosen at setup is empty, too long, or holds
// whitespace or control characters.
var ErrUsername = errors.New("username must be 1 to 64 characters without spaces")

// ValidateUsername is the rule every product applies to the administrator
// username an operator chooses at first-run setup, on the web page and in
// `<product> setup --username`. It is checked when the account is claimed, not
// when a record is decoded, so a stored account is never refused at load.
func ValidateUsername(name string) error {
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > MaxUsernameRunes {
		return ErrUsername
	}
	for _, r := range name {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return ErrUsername
		}
	}
	return nil
}
