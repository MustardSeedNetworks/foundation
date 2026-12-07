// SPDX-License-Identifier: BUSL-1.1

// Package logsafe makes a value the caller does not control safe to put in a
// log record: line breaks and other control characters are removed, so the
// value cannot forge or split a record in a text sink. A JSON handler escapes
// them anyway; the log is not always JSON.
package logsafe

import (
	"strings"
	"unicode"
)

// String returns s without line breaks or other control characters.
func String(s string) string {
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// Err is [String] of err's message, or "" for a nil error.
func Err(err error) string {
	if err == nil {
		return ""
	}
	return String(err.Error())
}
