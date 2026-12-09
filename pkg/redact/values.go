// SPDX-License-Identifier: BUSL-1.1

package redact

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// minSubstringSecretLen is the shortest secret removed wherever it appears. A
// shorter one ("abc") is removed only where it stands as a whole token, so it
// does not shred every word that happens to contain it.
const minSubstringSecretLen = 4

type secretForm struct {
	text      string
	wholeWord bool
}

// Values removes every known secret value from text, in every form error text
// and logs quote it: verbatim, Go-quoted (%q), JSON-escaped, and URL query- and
// path-escaped. It is exact where [String] guesses: a community string that
// looks like an ordinary word is removed by value, not by shape.
//
// Text is scanned once, trying the longest form first at each position, so a
// short secret inside a longer one cannot cut it and leave the rest, and a
// placeholder already written is never matched again.
func Values(text string, secrets []string) string {
	byFirst := formsByFirstByte(secrets)
	if len(byFirst) == 0 {
		return text
	}
	var b strings.Builder
	for i := 0; i < len(text); {
		if form, ok := formAt(text, i, byFirst[text[i]]); ok {
			b.WriteString(Placeholder)
			i += len(form)
			continue
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

// formsByFirstByte indexes every form of every secret by its first byte,
// longest first within each byte.
func formsByFirstByte(secrets []string) map[byte][]secretForm {
	index := make(map[byte][]secretForm)
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		wholeWord := len(secret) < minSubstringSecretLen
		for _, form := range encodedForms(secret) {
			if form == "" || slices.ContainsFunc(index[form[0]], func(f secretForm) bool { return f.text == form }) {
				continue
			}
			index[form[0]] = append(index[form[0]], secretForm{text: form, wholeWord: wholeWord})
		}
	}
	for first := range index {
		slices.SortStableFunc(index[first], func(a, b secretForm) int { return len(b.text) - len(a.text) })
	}
	return index
}

// formAt returns the longest form that starts at text[i] and, for a short
// secret, stands there as a whole token.
func formAt(text string, i int, forms []secretForm) (string, bool) {
	for _, form := range forms {
		if !strings.HasPrefix(text[i:], form.text) {
			continue
		}
		end := i + len(form.text)
		if form.wholeWord && ((i > 0 && isWordByte(text[i-1])) || (end < len(text) && isWordByte(text[end]))) {
			continue
		}
		return form.text, true
	}
	return "", false
}

func isWordByte(c byte) bool {
	return c == '_' || ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func encodedForms(secret string) []string {
	quoted := strconv.Quote(secret)
	forms := []string{secret, quoted[1 : len(quoted)-1], url.QueryEscape(secret), url.PathEscape(secret)}
	if encoded, err := json.Marshal(secret); err == nil {
		forms = append(forms, string(encoded[1:len(encoded)-1]))
	}
	return forms
}
