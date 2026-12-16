// SPDX-License-Identifier: BUSL-1.1

package route_test

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/httpserver/route"
)

const testCSP = "default-src 'self'; object-src 'none'; frame-ancestors 'none'"

func TestSecurityHeaders(t *testing.T) {
	mw, err := route.SecurityHeaders(testCSP)
	if err != nil {
		t.Fatal(err)
	}
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))

	for _, tc := range []struct {
		name     string
		tls      bool
		wantHSTS string
	}{
		{"plaintext has no HSTS", false, ""},
		{"TLS has HSTS", true, "max-age=31536000; includeSubDomains"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusTeapot {
				t.Fatalf("status %d: the handler did not run", w.Code)
			}
			want := map[string]string{
				"Content-Security-Policy":   testCSP,
				"X-Content-Type-Options":    "nosniff",
				"X-Frame-Options":           "DENY",
				"Referrer-Policy":           "no-referrer",
				"Permissions-Policy":        "camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnetometer=()",
				"Strict-Transport-Security": tc.wantHSTS,
				"X-Xss-Protection":          "",
			}
			for k, v := range want {
				if got := w.Header().Get(k); got != v {
					t.Errorf("%s = %q, want %q", k, got, v)
				}
			}
		})
	}
}

func TestSecurityHeadersRequiresCSP(t *testing.T) {
	for _, csp := range []string{"", "   "} {
		if _, err := route.SecurityHeaders(csp); err == nil {
			t.Errorf("SecurityHeaders(%q) succeeded; a page without a CSP must be refused", csp)
		}
	}
}

func TestCORSRefusesInadmissibleOrigins(t *testing.T) {
	for _, o := range []string{
		"*",
		"null",
		"",
		" https://a.example",
		"https://A.example",
		"https://a.example/",
		"https://a.example/path",
		"https://a.example?q=1",
		"https://user@a.example",
		"ftp://a.example",
		"a.example",
		"https://",
	} {
		if _, err := (route.CORS{Origins: []string{"https://ok.example", o}}).Middleware(recordErr(new(refusal))); err == nil {
			t.Errorf("origin %q accepted at construction", o)
		}
	}
	if _, err := (route.CORS{}).Middleware(nil); err == nil {
		t.Error("a nil ErrorFunc was accepted")
	}
}

type refusal struct {
	status int
	code   string
}

func recordErr(got *refusal) route.ErrorFunc {
	return func(w http.ResponseWriter, _ *http.Request, status int, code, _ string) {
		got.status, got.code = status, code
		w.WriteHeader(status)
	}
}

func TestCORS(t *testing.T) {
	cfg := route.CORS{
		Origins: []string{"https://console.example:9443"},
		Headers: []string{"X-Step-Up"},
		Expose:  []string{"X-Api-Version"},
	}
	priv := cfg
	priv.Private = true

	for _, tc := range []struct {
		name      string
		cors      route.CORS
		method    string
		origin    string
		preflight bool
		wantCode  int
		wantACAO  string
		reached   bool
	}{
		{"no origin passes untouched", cfg, http.MethodPost, "", false, http.StatusOK, "", true},
		{"same origin passes", cfg, http.MethodPost, "https://daemon.local:8443", false, http.StatusOK, "", true},
		{"listed origin is reflected", cfg, http.MethodPost, "https://console.example:9443", false, http.StatusOK, "https://console.example:9443", true},
		{"listed origin preflight", cfg, http.MethodOptions, "https://console.example:9443", true, http.StatusNoContent, "https://console.example:9443", false},
		{"unlisted origin refused", cfg, http.MethodPost, "https://attacker.example", false, http.StatusForbidden, "", false},
		{"unlisted preflight refused", cfg, http.MethodOptions, "https://attacker.example", true, http.StatusForbidden, "", false},
		{"null origin refused", cfg, http.MethodPost, "null", false, http.StatusForbidden, "", false},
		{"private origin refused without opt-in", cfg, http.MethodPost, "https://192.168.1.20", false, http.StatusForbidden, "", false},
		{"loopback refused without opt-in", cfg, http.MethodPost, "http://localhost:5173", false, http.StatusForbidden, "", false},
		{"RFC 1918 admitted with opt-in", priv, http.MethodPost, "https://192.168.1.20", false, http.StatusOK, "https://192.168.1.20", true},
		{"172.16/12 admitted with opt-in", priv, http.MethodPost, "https://172.31.0.1:8443", false, http.StatusOK, "https://172.31.0.1:8443", true},
		{"10/8 admitted with opt-in", priv, http.MethodPost, "http://10.0.0.210:8444", false, http.StatusOK, "http://10.0.0.210:8444", true},
		{"localhost admitted with opt-in", priv, http.MethodPost, "http://localhost:5173", false, http.StatusOK, "http://localhost:5173", true},
		{"IPv6 loopback admitted with opt-in", priv, http.MethodPost, "http://[::1]:5173", false, http.StatusOK, "http://[::1]:5173", true},
		{"IPv6 ULA admitted with opt-in", priv, http.MethodPost, "https://[fd00::1]", false, http.StatusOK, "https://[fd00::1]", true},
		{"172.32 is public", priv, http.MethodPost, "https://172.32.0.1", false, http.StatusForbidden, "", false},
		{"private-looking hostname refused", priv, http.MethodPost, "https://192.168.1.1.attacker.example", false, http.StatusForbidden, "", false},
		{"localhost subdomain refused", priv, http.MethodPost, "https://localhost.attacker.example", false, http.StatusForbidden, "", false},
		{"public address refused with opt-in", priv, http.MethodPost, "https://8.8.8.8", false, http.StatusForbidden, "", false},
		{"plain OPTIONS from listed origin reaches handler", cfg, http.MethodOptions, "https://console.example:9443", false, http.StatusOK, "https://console.example:9443", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got refusal
			mw, err := tc.cors.Middleware(recordErr(&got))
			if err != nil {
				t.Fatal(err)
			}
			reached := false
			h := mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))

			r := httptest.NewRequestWithContext(t.Context(), tc.method, "https://daemon.local:8443/api/v1/x", nil)
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.preflight {
				r.Header.Set("Access-Control-Request-Method", http.MethodPost)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)

			if w.Code != tc.wantCode {
				t.Errorf("status %d, want %d", w.Code, tc.wantCode)
			}
			if reached != tc.reached {
				t.Errorf("handler reached = %v, want %v", reached, tc.reached)
			}
			if acao := w.Header().Get("Access-Control-Allow-Origin"); acao != tc.wantACAO {
				t.Errorf("Allow-Origin %q, want %q", acao, tc.wantACAO)
			}
			if tc.wantACAO != "" && w.Header().Get("Access-Control-Allow-Credentials") != "true" {
				t.Error("an admitted origin did not get Allow-Credentials")
			}
			if tc.origin != "" && w.Header().Get("Vary") != "Origin" {
				t.Errorf("Vary = %q, want Origin", w.Header().Get("Vary"))
			}
			if tc.wantCode == http.StatusForbidden && got.code != route.CodeCORSRefused {
				t.Errorf("refusal code %q, want %q", got.code, route.CodeCORSRefused)
			}
			if tc.preflight && tc.wantCode == http.StatusNoContent {
				allow := w.Header().Get("Access-Control-Allow-Headers")
				for _, want := range []string{"Content-Type", "Authorization", "X-Csrf-Token", "X-Step-Up"} {
					if !strings.Contains(allow, want) {
						t.Errorf("Allow-Headers %q lacks %s", allow, want)
					}
				}
				if w.Header().Get("Access-Control-Allow-Methods") == "" || w.Header().Get("Access-Control-Max-Age") == "" {
					t.Error("preflight lacks Allow-Methods or Max-Age")
				}
			}
			if tc.wantACAO != "" && w.Header().Get("Access-Control-Expose-Headers") != "X-Api-Version" {
				t.Errorf("Expose-Headers = %q", w.Header().Get("Access-Control-Expose-Headers"))
			}
		})
	}
}
