// SPDX-License-Identifier: BUSL-1.1

package redact

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// The credential vocabulary, the one source for both [Key] and the
// key=value pattern in [String]. A name is split into words at punctuation and
// camelCase boundaries (sessionId is session, id).
var (
	// exactWords name a credential only as a whole word, because as a suffix
	// they hide inside ordinary words: spin, oauth.
	exactWords = []string{"pin", "pwd", "jwt", "auth", "otp"}

	// suffixWords name a credential as a word or the end of one: csrftoken,
	// mypassword, clientsecret.
	suffixWords = []string{
		"password", "passwd", "passphrase", "passcode", "secret", "token", "credential", "credentials",
		"cookie", "session", "bearer", "community", "authorization", "apikey", "accesskey", "privatekey",
	}

	// wordPairs name a credential as two adjacent words: api_key, clientId.
	wordPairs = [][2]string{{"api", "key"}, {"access", "key"}, {"private", "key"}, {"client", "id"}}
)

// Key reports whether a log attribute, map or header key names a secret:
// user_password, session_id, X-Api-Token, apiKey. Matching is by word, so
// ping, spinner, author and tokens_total name nothing secret.
func Key(key string) bool {
	words := splitWords(key)
	for i, w := range words {
		if slices.Contains(exactWords, w) {
			return true
		}
		for _, s := range suffixWords {
			if strings.HasSuffix(w, s) {
				return true
			}
		}
		if i+1 < len(words) && slices.Contains(wordPairs, [2]string{w, words[i+1]}) {
			return true
		}
	}
	return false
}

// splitWords lowercases key and splits it at every non-alphanumeric rune and
// camelCase boundary, keeping an acronym whole: APIKey is api, key.
func splitWords(key string) []string {
	var words []string
	var cur []rune
	runes := []rune(key)
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if unicode.IsUpper(r) && i > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

// credentialNamePattern is a regexp that matches a credential name ending
// where it is matched, built from the vocabulary above. A suffix word may be
// glued to its prefix (db_password, csrftoken); an exact word or pair must
// start a word (user_pin, not spin).
func credentialNamePattern() string {
	exact := slices.Clone(exactWords)
	for _, p := range wordPairs {
		exact = append(exact, p[0]+`[_.-]?`+p[1])
	}
	exact = append(exact, `access[_.-]?key[_.-]?id`)
	return `\b(?:[A-Za-z0-9]+[_.-])*(?:` + strings.Join(exact, "|") + `)` +
		`|[A-Za-z0-9_.-]*(?:` + strings.Join(suffixWords, "|") + `)`
}

// assignment is a credential name, an optional closing quote (JSON), a
// separator, then the value: a double- or single-quoted string, or a bare run
// that ends only at whitespace or & (a query string).
var assignment = regexp.MustCompile(`(?i)(` + credentialNamePattern() + `)` +
	`("?\s*[:=]\s*)` +
	`("(?:[^"\\]|\\.)*"|'[^']*'|[^\s&]+)`)
