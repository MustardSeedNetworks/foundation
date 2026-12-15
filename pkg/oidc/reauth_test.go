// SPDX-License-Identifier: BUSL-1.1

package oidc_test

import (
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/MustardSeedNetworks/foundation/pkg/oidc"
)

func TestBeginReauth(t *testing.T) {
	t.Parallel()
	const maxAge = 5 * time.Minute
	began := time.Now().Truncate(time.Second)
	tests := []struct {
		name     string
		authTime time.Time     // zero leaves the claim out
		complete time.Duration // when Complete runs, after the start
		want     error
	}{
		{name: "fresh sign-in", authTime: began.Add(20 * time.Second), complete: 30 * time.Second},
		{name: "within clock skew of the start", authTime: began.Add(-oidc.ClockSkew / 2), complete: time.Minute},
		{name: "no auth_time", complete: time.Minute, want: oidc.ErrStaleAuth},
		{name: "answered from an earlier session", authTime: began.Add(-time.Hour), complete: time.Minute, want: oidc.ErrStaleAuth},
		{name: "older than max_age", authTime: began, complete: maxAge + 2*oidc.ClockSkew, want: oidc.ErrStaleAuth},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			idp := newTestIdP(t)
			p := newProvider(t, idp)
			now := began
			oidc.SetNow(p, func() time.Time { return now })
			var seen authorization
			idp.claims = func(a authorization) jwt.MapClaims {
				seen = a
				c := idp.defaultClaims(a)
				c["iat"] = now.Unix()
				c["exp"] = now.Add(5 * time.Minute).Unix()
				if !tt.authTime.IsZero() {
					c["auth_time"] = tt.authTime.Unix()
				}
				return c
			}
			c, err := p.BeginReauth(t.Context(), maxAge)
			if err != nil {
				t.Fatal(err)
			}
			code, state := idp.authorize(c.AuthURL)
			now = began.Add(tt.complete)
			id, err := p.Complete(t.Context(), c.State, state, code)
			if seen.prompt != "login" || seen.maxAge != "300" {
				t.Fatalf("prompt = %q, max_age = %q; want login, 300", seen.prompt, seen.maxAge)
			}
			if tt.want != nil {
				if !errors.Is(err, tt.want) {
					t.Fatalf("err = %v, want %v", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			if !id.AuthTime.Equal(tt.authTime) {
				t.Fatalf("AuthTime = %v, want %v", id.AuthTime, tt.authTime)
			}
		})
	}
}

func TestBeginReauthRefusesASubSecondMaxAge(t *testing.T) {
	t.Parallel()
	p := newProvider(t, newTestIdP(t))
	if _, err := p.BeginReauth(t.Context(), 500*time.Millisecond); !errors.Is(err, oidc.ErrConfig) {
		t.Fatalf("err = %v, want ErrConfig", err)
	}
}

// A plain sign-in sends neither parameter and does not need auth_time, but
// reports it when the provider sends one.
func TestBeginLeavesReauthOff(t *testing.T) {
	t.Parallel()
	idp := newTestIdP(t)
	p := newProvider(t, idp)
	var seen authorization
	at := time.Now().Add(-time.Hour).Truncate(time.Second)
	idp.claims = func(a authorization) jwt.MapClaims {
		seen = a
		c := idp.defaultClaims(a)
		c["auth_time"] = at.Unix()
		return c
	}
	id, err := login(t, p, idp)
	if err != nil {
		t.Fatal(err)
	}
	if seen.prompt != "" || seen.maxAge != "" {
		t.Fatalf("prompt = %q, max_age = %q; want neither", seen.prompt, seen.maxAge)
	}
	if !id.AuthTime.Equal(at) {
		t.Fatalf("AuthTime = %v, want %v", id.AuthTime, at)
	}
}
