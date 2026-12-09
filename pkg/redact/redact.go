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

var (
	// spoken is a credential named in prose: "password hunter2".
	spoken = regexp.MustCompile(`(?i)\b(token|community|password|passphrase|secret|api[_-]?key)(\s+)[^\s,;:]+`)

	// bearer is an Authorization Bearer scheme and its token68 credential.
	bearer = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+`)

	// basic is an HTTP Basic scheme followed by something base64-shaped;
	// basicCredential decides whether it is one.
	basic = regexp.MustCompile(`(?i)\b(basic)\s+([A-Za-z0-9+/]+={0,2})`)

	// authority is a URL's scheme and authority, up to the path, query,
	// fragment or whitespace; redactUserinfo finds the password in it.
	authority = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s/?#]+`)

	// privateKeyBlock is a PEM private key of any type, to the END line or,
	// when the text was cut short, to the end of the text.
	privateKeyBlock = regexp.MustCompile(
		`-----BEGIN[ A-Z0-9]*PRIVATE KEY-----(?s:.*?)(?:-----END[ A-Z0-9]*PRIVATE KEY-----|$)`)

	shapes = []*regexp.Regexp{
		// JSON Web Tokens.
		regexp.MustCompile(`eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*`),
		// Licence keys as pkg/license issues them.
		regexp.MustCompile(`MSN1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`),
		// Password hashes in PHC form (argon2, bcrypt): offline-crackable.
		regexp.MustCompile(`\$(?:argon2(?:id|i|d)|2[abxy])\$[^\s"']+`),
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
// the password in a URL, a value assigned to a credential name (key=value,
// key: value, "key": "value"), private keys, licence keys, password hashes,
// JWTs, cloud and forge tokens, Social Security numbers, email addresses and
// payment card numbers.
func String(s string) string { return std.String(s) }

// String is [String] with the redactor's extra names.
func (r *Redactor) String(s string) string {
	s = bearer.ReplaceAllString(s, "${1} "+Placeholder)
	s = basic.ReplaceAllStringFunc(s, func(m string) string {
		parts := basic.FindStringSubmatch(m)
		if !basicCredential(parts[2]) {
			return m
		}
		return parts[1] + " " + Placeholder
	})
	s = authority.ReplaceAllStringFunc(s, redactUserinfo)
	// A private key block goes first and whole: after "key:" it must not
	// lose only its BEGIN line to the name=value rule. The other shapes come
	// after the pairs, so one (an email, a host) cannot swallow the name of a
	// pair that follows it.
	s = privateKeyBlock.ReplaceAllString(s, Placeholder)
	s = r.replaceAssigned(s)
	for _, shape := range shapes {
		s = shape.ReplaceAllString(s, Placeholder)
	}
	return redactCards(s)
}

// Cause is [String] for the text of an error about to be logged: it also
// removes a credential named in prose ("community public refused"), which
// error messages carry and ordinary log messages ("token refresh failed") must
// keep. It is the scrubber for apierr.Resolver.
func Cause(s string) string { return std.Cause(s) }

// Cause is [Cause] with the redactor's extra names.
func (r *Redactor) Cause(s string) string {
	return spoken.ReplaceAllString(r.String(s), "${1}${2}"+Placeholder)
}

// redactUserinfo replaces the password in a URL's authority: everything
// between the first ':' after the user name and the last '@', so a password
// holding '@' or ':' is removed whole.
func redactUserinfo(auth string) string {
	start := strings.Index(auth, "://") + len("://")
	at := strings.LastIndexByte(auth, '@')
	if at < start {
		return auth
	}
	colon := strings.IndexByte(auth[start:at], ':')
	if colon < 0 {
		return auth
	}
	return auth[:start+colon+1] + Placeholder + auth[at:]
}

// schemeAlreadyRedacted reports whether an assigned value is an
// authorization scheme whose credential [String] already removed
// (Authorization: Bearer [REDACTED]), so the scheme can stay.
func schemeAlreadyRedacted(value, rest string) bool {
	return (strings.EqualFold(value, "bearer") || strings.EqualFold(value, "basic")) &&
		strings.HasPrefix(rest, " "+Placeholder)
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

// Headers returns h flattened for logging, the value of each sensitive header
// (the list above, or any name [Key] matches) replaced by [Placeholder] and
// every other value passed through [String].
func Headers(h http.Header) map[string]string { return std.Headers(h) }

// Headers is [Headers] with the redactor's extra names.
func (r *Redactor) Headers(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for name, values := range h {
		if sensitiveHeaders[strings.ToLower(name)] || r.Key(name) {
			out[name] = Placeholder
			continue
		}
		out[name] = r.String(strings.Join(values, ", "))
	}
	return out
}
