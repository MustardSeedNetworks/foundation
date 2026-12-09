// SPDX-License-Identifier: BUSL-1.1

package redact_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/redact"
)

func TestRedactorAddsNames(t *testing.T) {
	r := redact.New(redact.Options{Names: []string{"receiver", "Hash", "client_id"}, ValueKeyNames: []string{"key"}})

	for _, key := range []string{"receiver_url", "alertReceiver", "password_hash", "hash", "clientId", "password"} {
		if !r.Key(key) {
			t.Errorf("Key(%q) = false with the extra names", key)
		}
	}
	for _, key := range []string{"key", "cache_key", "username"} {
		if r.Key(key) {
			t.Errorf("Key(%q) = true; a value-key name must not reach attribute keys", key)
		}
	}
	if redact.Key("alertReceiver") || redact.Key("clientId") {
		t.Error("the package-level Key took a product's extra names")
	}

	text := "receiver_url=https://hooks.example/abc hash=$1$x client_id=c1 user=bob"
	want := "receiver_url=[REDACTED] hash=[REDACTED] client_id=[REDACTED] user=bob"
	if got := r.String(text); got != want {
		t.Errorf("String(%q)\n got %q\nwant %q", text, got, want)
	}
	if got := redact.String("hash=abc"); got != "hash=abc" {
		t.Errorf("package-level String(hash=abc) = %q", got)
	}
	if got := r.Cause("community public refused"); got != "community [REDACTED] refused" {
		t.Errorf("Cause lost the built-in rules: %q", got)
	}

	m := r.Map(map[string]any{"key_id": "k1", "nested": map[string]any{"signing_key": "k2", "keyring": "k3"}, "name": "n"})
	out := strings.Join([]string{m["key_id"].(string), m["name"].(string)}, ",")
	if out != "[REDACTED],n" {
		t.Errorf("Map = %v", m)
	}
	if nested := m["nested"].(map[string]any); nested["keyring"] != redact.Placeholder {
		t.Errorf("nested = %v, want value-key names applied at depth", nested)
	}
}

func TestRedactorHandler(t *testing.T) {
	r := redact.New(redact.Options{Names: []string{"receiver"}, ValueKeyNames: []string{"key"}})
	var buf bytes.Buffer
	slog.New(r.NewHandler(slog.NewTextHandler(&buf, nil))).Info("x",
		"key", "config.timeout", "receiver", "rcv-secret", "fields", map[string]any{"api_key_id": "kid-secret"},
	)
	out := buf.String()
	for _, leak := range []string{"rcv-secret", "kid-secret"} {
		if strings.Contains(out, leak) {
			t.Errorf("handler leaks %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, "key=config.timeout") {
		t.Errorf("handler hid an attribute key a value-key name must not reach: %s", out)
	}
}

// A private key after a name the redactor treats as a credential goes whole.
func TestRedactorKeepsShapesWhole(t *testing.T) {
	r := redact.New(redact.Options{Names: []string{"key"}})
	text := "key:\n" + pem("", "MIIEvQIBADANBgkq") + "\nafter"
	got := r.String(text)
	if strings.Contains(got, "MIIEvQIBADANBgkq") || got != "key:\n[REDACTED]\nafter" {
		t.Errorf("String(%q) = %q", text, got)
	}
}
