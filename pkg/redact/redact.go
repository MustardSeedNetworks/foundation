// SPDX-License-Identifier: BUSL-1.1

// Package redact removes secrets from what a product logs: credentials in free
// text, secret values the caller knows, sensitive HTTP headers and attribute
// keys. [NewHandler] applies it to every slog record, so a product wires it once
// under its sinks and callers log values without scrubbing them first.
//
// A redacted value becomes [Placeholder]. The name it was given stays, so
// "password=hunter2" logs as "password=[REDACTED]" and a reader still sees
// which field was removed.
//
// Redaction is idempotent: text that already passed through it comes back
// unchanged, because a cause scrubbed for one log line is often logged again by
// the handler.
package redact

import (
	"encoding/base64"
	"net/http"
	"regexp"
	"strings"
)

// Placeholder replaces every removed value. It is one fixed string rather than
// a length-preserving mask, so a reader sees that a value was removed rather
// than obscured.
const Placeholder = "[REDACTED]"

// credentialNames are the names, as a regexp alternation, whose assigned value
// is a credential. Any prefix is allowed, so db_password and csrf_token match;
// the name must end at the separator, so password_hash and token_count do not.
const credentialNames = `password|passwd|pwd|passphrase|pin|secret|token|auth|` +
	`api[_-]?key|apikey|access[_-]?key|private[_-]?key|privatekey|` +
	`client[_-]?id|credentials?|community|aws[_-]?access[_-]?key[_-]?id`

var (
	// assignment is a credential name, an optional closing quote (JSON), a
	// separator, then the value: a double- or single-quoted string, or a bare
	// run that ends only at whitespace or & (a query string).
	assignment = regexp.MustCompile(`(?i)([A-Za-z0-9_.-]*(?:` + credentialNames + `))` +
		`("?\s*[:=]\s*)` +
		`("(?:[^"\\]|\\.)*"|'[^']*'|[^\s&]+)`)

	// spoken is a credential named in prose: "password hunter2".
	spoken = regexp.MustCompile(`(?i)\b(token|community|password|passphrase|secret|api[_-]?key)(\s+)[^\s,;:]+`)

	// bearer is an Authorization Bearer scheme and its token68 credential.
	bearer = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+`)

	// basic is an HTTP Basic scheme followed by something base64-shaped;
	// basicCredential decides whether it is one.
	basic = regexp.MustCompile(`(?i)\b(basic)\s+([A-Za-z0-9+/]+={0,2})`)

	shapes = []*regexp.Regexp{
		// PEM private keys of every type, to the END line or, when the text
		// was cut short, to the end of the text.
		regexp.MustCompile(`-----BEGIN[ A-Z0-9]*PRIVATE KEY-----(?s:.*?)(?:-----END[ A-Z0-9]*PRIVATE KEY-----|$)`),
		// JSON Web Tokens.
		regexp.MustCompile(`eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*`),
		// AWS access key IDs, long-lived and temporary.
		regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`),
		// GitHub and GitLab tokens.
		regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{36,}`),
		regexp.MustCompile(`github_pat_[A-Za-z0-9_]{22,}`),
		regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20,}`),
		// US Social Security numbers.
		regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
		// Email addresses.
		regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`),
	}
)

// String removes credentials from free text: bearer and basic credentials,
// a value assigned to a credential name (key=value, key: value, "key": "value"),
// private keys, JWTs, cloud and forge tokens, Social Security numbers, email
// addresses and payment card numbers.
func String(s string) string {
	s = bearer.ReplaceAllString(s, "${1} "+Placeholder)
	s = basic.ReplaceAllStringFunc(s, func(m string) string {
		parts := basic.FindStringSubmatch(m)
		if !basicCredential(parts[2]) {
			return m
		}
		return parts[1] + " " + Placeholder
	})
	s = replaceAssigned(s)
	for _, shape := range shapes {
		s = shape.ReplaceAllString(s, Placeholder)
	}
	return redactCards(s)
}

// Cause is [String] for the text of an error about to be logged: it also
// removes a credential named in prose ("community public refused"), which
// error messages carry and ordinary log messages ("token refresh failed") must
// keep. It is the scrubber for apierr.Resolver.
func Cause(s string) string {
	return spoken.ReplaceAllString(String(s), "${1}${2}"+Placeholder)
}

// replaceAssigned masks the value of every credential assignment, keeping the
// name, the separator and the value's quotes.
func replaceAssigned(s string) string {
	matches := assignment.FindAllStringSubmatchIndex(s, -1)
	if matches == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range matches {
		valueStart, valueEnd := m[6], m[7]
		b.WriteString(s[last:valueStart])
		if q := s[valueStart]; q == '"' || q == '\'' {
			b.WriteByte(q)
			b.WriteString(Placeholder)
			b.WriteByte(q)
		} else {
			b.WriteString(Placeholder)
		}
		last = valueEnd
	}
	b.WriteString(s[last:])
	return b.String()
}

// basicCredential reports whether token is an HTTP Basic credential: base64
// of "user:password". The check keeps "basic connectivity" readable.
func basicCredential(token string) bool {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if decoded, err := enc.DecodeString(token); err == nil {
			return strings.ContainsRune(string(decoded), ':')
		}
	}
	return false
}

// sensitiveHeaders are the request and response headers whose value is never
// logged: credentials, and client addresses a proxy forwards, which are
// personal data and spoofable.
var sensitiveHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"api-key":             true,
	"apikey":              true,
	"x-auth-token":        true,
	"x-access-token":      true,
	"x-refresh-token":     true,
	"x-session-token":     true,
	"x-oauth-token":       true,
	"x-csrf-token":        true,
	"x-xsrf-token":        true,
	"x-client-id":         true,
	"x-client-secret":     true,
	"x-forwarded-for":     true,
	"x-real-ip":           true,
	"x-client-ip":         true,
	"x-cluster-client-ip": true,
	"cf-connecting-ip":    true,
	"true-client-ip":      true,
	"forwarded":           true,
}

// Headers returns h flattened for logging, each sensitive header's value
// replaced by [Placeholder] and every other value passed through [String].
func Headers(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for name, values := range h {
		if sensitiveHeaders[strings.ToLower(name)] {
			out[name] = Placeholder
			continue
		}
		out[name] = String(strings.Join(values, ", "))
	}
	return out
}

// sensitiveKeyParts are the substrings that mark an attribute or map key as
// holding a secret.
var sensitiveKeyParts = []string{
	"password", "passwd", "pwd", "passphrase", "secret", "token",
	"api_key", "api-key", "apikey", "access_key", "accesskey",
	"private_key", "private-key", "privatekey",
	"auth", "bearer", "credential", "jwt", "session", "cookie", "community",
}

// Key reports whether a log attribute or map key names a secret, matched
// case-insensitively anywhere in the key: user_password and session_id do.
func Key(key string) bool {
	lower := strings.ToLower(key)
	for _, part := range sensitiveKeyParts {
		if strings.Contains(lower, part) {
			return true
		}
	}
	return false
}

// Map returns a copy of m with the value of every sensitive key replaced by
// [Placeholder] and every other string value passed through [String]. Other
// values are copied as they are.
func Map(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if Key(k) {
			out[k] = Placeholder
			continue
		}
		if s, ok := v.(string); ok {
			v = String(s)
		}
		out[k] = v
	}
	return out
}
