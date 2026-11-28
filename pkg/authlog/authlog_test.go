// SPDX-License-Identifier: BUSL-1.1

package authlog_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/authlog"
)

func TestForbidden(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		reason   authlog.Reason
		username string
		want     string
	}{
		{name: "credentials", reason: authlog.ReasonCredentials, want: "credentials"},
		{name: "role", reason: authlog.ReasonRole, username: "operator", want: "role"},
		{name: "scope", reason: authlog.ReasonScope, want: "scope"},
		{name: "locked", reason: authlog.ReasonLocked, username: "admin", want: "locked"},
		{name: "host", reason: authlog.ReasonHost, want: "host"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, nil))
			r := httptest.NewRequestWithContext(t.Context(), "DELETE", "/api/v1/things?x=secret", nil)

			authlog.Forbidden(t.Context(), logger, r, tt.reason, "198.51.100.7", tt.username)

			var rec map[string]any
			if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
				t.Fatalf("record is not JSON: %v", err)
			}
			want := map[string]any{
				"event":     "auth.forbidden",
				"reason":    tt.want,
				"client_ip": "198.51.100.7",
				"path":      "/api/v1/things",
				"method":    "DELETE",
				"level":     "WARN",
			}
			for k, v := range want {
				if rec[k] != v {
					t.Errorf("%s = %v, want %v", k, rec[k], v)
				}
			}
			got, has := rec["username"]
			if tt.username == "" && has {
				t.Errorf("username present for an anonymous denial: %v", got)
			}
			if tt.username != "" && got != tt.username {
				t.Errorf("username = %v, want %v", got, tt.username)
			}
		})
	}
}

func TestForbidden_StripsControlCharactersFromCallerValues(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/ok", nil)
	r.URL.Path = "/a\r\nevent=auth.ok\x1b[2J"

	authlog.Forbidden(t.Context(), logger, r, authlog.ReasonCredentials, "10.0.0.1\nlevel=INFO", "bob\r\nreason=role\x00")

	out := buf.String()
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("record split across lines: %q", out)
	}
	for _, bad := range []string{"\r", "\x1b", "\x00"} {
		if strings.Contains(out, bad) {
			t.Errorf("control character %q survived: %q", bad, out)
		}
	}
	for _, want := range []string{"/aevent=auth.ok", "10.0.0.1level=INFO", "bobreason=role"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
}
