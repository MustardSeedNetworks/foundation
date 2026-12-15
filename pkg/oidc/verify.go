// SPDX-License-Identifier: BUSL-1.1

package oidc

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type idClaims struct {
	jwt.RegisteredClaims
	Nonce           string   `json:"nonce"`
	AuthorizedParty string   `json:"azp"`
	Email           string   `json:"email"`
	EmailVerified   flexBool `json:"email_verified"`
	Name            string   `json:"name"`
	// AuthTime is optional unless the request sent max_age.
	AuthTime *jwt.NumericDate `json:"auth_time"`

	raw map[string]json.RawMessage
}

func (c *idClaims) UnmarshalJSON(b []byte) error {
	type plain idClaims
	if err := json.Unmarshal(b, (*plain)(c)); err != nil {
		return err
	}
	return json.Unmarshal(b, &c.raw)
}

// flexBool accepts true and "true": some providers send email_verified as a
// string.
type flexBool bool

func (f *flexBool) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch t := v.(type) {
	case bool:
		*f = flexBool(t)
	case string:
		parsed, err := strconv.ParseBool(t)
		if err != nil {
			return fmt.Errorf("email_verified %q: %w", t, err)
		}
		*f = flexBool(parsed)
	case nil:
		*f = false
	default:
		return fmt.Errorf("email_verified has type %T", v)
	}
	return nil
}

func (p *Provider) verify(ctx context.Context, meta *metadata, raw, nonce string) (*Identity, error) {
	if len(raw) > maxIDTokenBytes {
		return nil, fmt.Errorf("%w: token exceeds %d bytes", ErrIDToken, maxIDTokenBytes)
	}
	parser := jwt.NewParser(
		jwt.WithValidMethods(meta.algs),
		jwt.WithIssuer(p.cfg.Issuer),
		jwt.WithAudience(p.cfg.ClientID),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(ClockSkew),
		jwt.WithTimeFunc(p.clock),
	)
	var claims idClaims
	_, err := parser.ParseWithClaims(raw, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		k, err := p.keys.lookup(ctx, kid)
		if err != nil {
			return nil, err
		}
		if k.alg != "" && k.alg != t.Method.Alg() {
			return nil, fmt.Errorf("key %q is for %s, token is %s", kid, k.alg, t.Method.Alg())
		}
		// The signing method checks the key's type, so an RSA key can only
		// verify an RS/PS token and an EC key an ES one.
		return k.key, nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIDToken, err)
	}

	switch {
	case claims.Subject == "":
		return nil, fmt.Errorf("%w: no sub", ErrIDToken)
	case len(claims.Audience) > 1 && claims.AuthorizedParty == "":
		return nil, fmt.Errorf("%w: several audiences and no azp", ErrIDToken)
	case claims.AuthorizedParty != "" && claims.AuthorizedParty != p.cfg.ClientID:
		return nil, fmt.Errorf("%w: azp is another client", ErrIDToken)
	case subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1:
		return nil, fmt.Errorf("%w: nonce does not match this sign-in", ErrIDToken)
	}

	groups, err := stringList(claims.raw[p.cfg.GroupsClaim])
	if err != nil {
		return nil, fmt.Errorf("%w: claim %q: %w", ErrIDToken, p.cfg.GroupsClaim, err)
	}
	return &Identity{
		Issuer:        claims.Issuer,
		Subject:       claims.Subject,
		Email:         claims.Email,
		EmailVerified: bool(claims.EmailVerified),
		Name:          claims.Name,
		Groups:        groups,
		AuthTime:      authTime(claims.AuthTime),
	}, nil
}

// stringList reads a claim that is a string array or a single string.
func stringList(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, errors.New("not a string or a list of strings")
	}
	return []string{one}, nil
}

func authTime(d *jwt.NumericDate) time.Time {
	if d == nil {
		return time.Time{}
	}
	return d.Time
}
