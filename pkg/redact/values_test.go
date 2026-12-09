// SPDX-License-Identifier: BUSL-1.1

package redact_test

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/redact"
)

// Ported from niac's internal/support ScrubText tests, hardened after a
// security review: these are the floor.

func TestValuesRemovesKnownValues(t *testing.T) {
	got := redact.Values("walking sw1 with s3cret then done", []string{"s3cret"})
	if got != "walking sw1 with [REDACTED] then done" {
		t.Errorf("Values() = %q", got)
	}
}

func TestValuesRemovesEncodedForms(t *testing.T) {
	const value = `p@ss "w&rd"/<x> y`
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct{ name, text string }{
		{"verbatim", "community " + value + " refused"},
		{"go-quoted", fmt.Sprintf("community %q refused", value)},
		{"json-escaped", `{"community":` + string(encoded) + `}`},
		{"url-query-escaped", "https://host/walk?community=" + url.QueryEscape(value)},
		{"url-path-escaped", "https://host/walk/" + url.PathEscape(value)},
	}
	leaks := []string{value, `p@ss \"w&rd\"`, `p@ss \u0026`, url.QueryEscape(value), url.PathEscape(value), "w&rd"}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := redact.Values(tt.text, []string{value})
			for _, leak := range leaks {
				if strings.Contains(got, leak) {
					t.Fatalf("Values(%q) = %q still holds %q", tt.text, got, leak)
				}
			}
			if !strings.Contains(got, redact.Placeholder) {
				t.Fatalf("Values(%q) = %q, want the placeholder", tt.text, got)
			}
		})
	}
}

func TestValuesRemovesShortSecretsAsWholeTokens(t *testing.T) {
	tests := []struct{ text, want string }{
		{"community abc refused", "community [REDACTED] refused"},
		{`community "abc" refused`, `community "[REDACTED]" refused`},
		{"abc abc", "[REDACTED] [REDACTED]"},
		{"abc,abc;abc", "[REDACTED],[REDACTED];[REDACTED]"},
		{"fabric cabcd abcs abc_d", "fabric cabcd abcs abc_d"},
		{"abc", "[REDACTED]"},
	}
	for _, tt := range tests {
		if got := redact.Values(tt.text, []string{"abc"}); got != tt.want {
			t.Errorf("Values(%q) = %q, want %q", tt.text, got, tt.want)
		}
	}
}

func TestValuesReplacesOverlappingSecretsWhole(t *testing.T) {
	tests := []struct {
		secrets []string
		text    string
	}{
		{[]string{"pub", "public-ro"}, "communities public-ro and pub"},
		{[]string{"public", "public-ro"}, "communities public-ro and public"},
		{[]string{"public-ro", "pub"}, `community "public-ro" refused`},
	}
	for _, tt := range tests {
		got := redact.Values(tt.text, tt.secrets)
		for _, leak := range []string{"pub", "-ro", "lic"} {
			if strings.Contains(got, leak) {
				t.Errorf("Values(%q, %q) = %q leaves %q", tt.text, tt.secrets, got, leak)
			}
		}
	}
}

// A secret that is a substring of the placeholder cannot rewrite a placeholder
// already written, because the text is scanned once.
func TestValuesDoesNotRescanItsOwnOutput(t *testing.T) {
	got := redact.Values("key RED and REDACTED", []string{"REDACTED", "RED"})
	if got != "key [REDACTED] and [REDACTED]" {
		t.Errorf("Values() = %q", got)
	}
}

func TestValuesWithNoSecretsIsIdentity(t *testing.T) {
	for _, secrets := range [][]string{nil, {""}} {
		if got := redact.Values("password=x", secrets); got != "password=x" {
			t.Errorf("Values(%q) = %q", secrets, got)
		}
	}
}

// niac's ScrubLogText is Values then Cause: known values, credential shapes,
// then a credential named in prose.
func TestValuesThenCause(t *testing.T) {
	log := strings.Join([]string{
		`msg="get" community=unknown-to-us`,
		`msg="auth" header="Bearer never-seen-token"`,
		`msg="login" password: hunter2`,
		`device core rejected community s3cretvalue`,
		`msg="listening" addr=0.0.0.0:8445`,
	}, "\n")
	got := redact.Cause(redact.Values(log, []string{"s3cretvalue"}))
	for _, secret := range []string{"unknown-to-us", "never-seen-token", "hunter2", "s3cretvalue"} {
		if strings.Contains(got, secret) {
			t.Errorf("scrubbed text still holds %q:\n%s", secret, got)
		}
	}
	if !strings.Contains(got, "addr=0.0.0.0:8445") {
		t.Errorf("scrubbing removed a diagnostic line:\n%s", got)
	}
}
