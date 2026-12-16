// SPDX-License-Identifier: BUSL-1.1

package oidc_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testClientID = "seed-client"

// testIdP is an in-process OpenID provider: discovery, JWKS, and a token
// endpoint that checks the PKCE verifier against the challenge the
// authorization request carried.
type testIdP struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	key        *rsa.PrivateKey
	kid        string
	pending    map[string]authorization // code -> what /authorize saw
	discovery  map[string]any
	jwksFetch  atomic.Int32
	tokenError string

	// claims builds the ID token claims for a code; tests replace it to
	// tamper with one claim. sign signs them; tests replace it to forge.
	claims func(a authorization) jwt.MapClaims
	sign   func(c jwt.MapClaims) string
}

type authorization struct {
	nonce     string
	challenge string
	method    string
	prompt    string
	maxAge    string
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	idp := &testIdP{t: t, pending: map[string]authorization{}}
	idp.rotateKey("key-1")

	mux := http.NewServeMux()
	idp.srv = httptest.NewTLSServer(mux)
	t.Cleanup(idp.srv.Close)

	idp.discovery = map[string]any{
		"issuer":                                idp.srv.URL,
		"authorization_endpoint":                idp.srv.URL + "/authorize",
		"token_endpoint":                        idp.srv.URL + "/token",
		"jwks_uri":                              idp.srv.URL + "/jwks",
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
	}
	idp.claims = idp.defaultClaims
	idp.sign = idp.signRS256

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		idp.mu.Lock()
		defer idp.mu.Unlock()
		writeJSON(w, idp.discovery)
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		idp.jwksFetch.Add(1)
		idp.mu.Lock()
		defer idp.mu.Unlock()
		pub := idp.key.PublicKey
		writeJSON(w, map[string]any{"keys": []map[string]string{{
			"kty": "RSA",
			"kid": idp.kid,
			"use": "sig",
			"alg": "RS256",
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", idp.token)
	return idp
}

func (idp *testIdP) rotateKey(kid string) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		idp.t.Fatal(err)
	}
	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.key, idp.kid = key, kid
}

// authorize plays the browser and the IdP's login page: it accepts the
// authorization URL the relying party produced and returns a code.
func (idp *testIdP) authorize(authURL string) (code, state string) {
	idp.t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		idp.t.Fatal(err)
	}
	q := u.Query()
	for _, k := range []string{"response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge"} {
		if q.Get(k) == "" {
			idp.t.Fatalf("authorization URL lacks %s: %s", k, authURL)
		}
	}
	code = rand.Text()
	idp.mu.Lock()
	idp.pending[code] = authorization{
		nonce:     q.Get("nonce"),
		challenge: q.Get("code_challenge"),
		method:    q.Get("code_challenge_method"),
		prompt:    q.Get("prompt"),
		maxAge:    q.Get("max_age"),
	}
	idp.mu.Unlock()
	return code, q.Get("state")
}

func (idp *testIdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
		idp.mu.Lock()
		ok = slices.Contains(idp.discovery["token_endpoint_auth_methods_supported"].([]string), "client_secret_post")
		idp.mu.Unlock()
	}
	if !ok || id != testClientID || secret != "s3cret" {
		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, map[string]string{"error": "invalid_client"})
		return
	}
	idp.mu.Lock()
	a, found := idp.pending[r.PostForm.Get("code")]
	delete(idp.pending, r.PostForm.Get("code"))
	tokenError := idp.tokenError
	idp.mu.Unlock()

	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	switch {
	case tokenError != "":
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": tokenError})
		return
	case !found, a.method != "S256", base64.RawURLEncoding.EncodeToString(sum[:]) != a.challenge:
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_grant"})
		return
	}
	writeJSON(w, map[string]string{
		"access_token": "opaque",
		"token_type":   "Bearer",
		"id_token":     idp.sign(idp.claims(a)),
	})
}

func (idp *testIdP) defaultClaims(a authorization) jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss":            idp.srv.URL,
		"sub":            "user-123",
		"aud":            testClientID,
		"exp":            now.Add(5 * time.Minute).Unix(),
		"iat":            now.Unix(),
		"nonce":          a.nonce,
		"email":          "ops@example.test",
		"email_verified": true,
		"name":           "Ops Person",
		"groups":         []string{"seed-admins", "netops"},
	}
}

func (idp *testIdP) signRS256(c jwt.MapClaims) string {
	idp.mu.Lock()
	key, kid := idp.key, idp.kid
	idp.mu.Unlock()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(key)
	if err != nil {
		idp.t.Fatal(err)
	}
	return s
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
