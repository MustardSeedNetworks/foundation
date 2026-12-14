// SPDX-License-Identifier: BUSL-1.1

package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// allowedAlgs are the ID token signatures accepted: asymmetric only, so a
// verifier never holds a secret an attacker can also sign with.
var allowedAlgs = []string{
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
	"EdDSA",
}

// minRSABits refuses keys a provider should not be signing with.
const minRSABits = 2048

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type publicKey struct {
	key crypto.PublicKey
	alg string // the JWK's own alg, when it names one
}

// keySet caches the issuer's signing keys. A miss refetches, at most once per
// minRefetch, so tokens naming unknown key IDs cannot make every callback hit
// the issuer.
type keySet struct {
	fetch      func(ctx context.Context) (map[string]publicKey, error)
	minRefetch time.Duration
	now        func() time.Time

	mu        sync.Mutex
	keys      map[string]publicKey
	fetchedAt time.Time
}

func (s *keySet) lookup(ctx context.Context, kid string) (publicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, ok := s.find(kid); ok {
		return k, nil
	}
	if s.keys != nil && s.now().Sub(s.fetchedAt) < s.minRefetch {
		return publicKey{}, fmt.Errorf("no signing key %q", kid)
	}
	keys, err := s.fetch(ctx)
	if err != nil {
		return publicKey{}, err
	}
	s.keys, s.fetchedAt = keys, s.now()
	if k, ok := s.find(kid); ok {
		return k, nil
	}
	return publicKey{}, fmt.Errorf("no signing key %q", kid)
}

// find matches kid; a token without one is accepted only when the set holds
// exactly one key, so there is nothing to choose between.
func (s *keySet) find(kid string) (publicKey, bool) {
	if kid == "" && len(s.keys) == 1 {
		for _, k := range s.keys {
			return k, true
		}
	}
	k, ok := s.keys[kid]
	return k, ok
}

func (p *Provider) fetchKeys(ctx context.Context) (map[string]publicKey, error) {
	meta, err := p.discover(ctx)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := p.getJSON(ctx, meta.JWKSURI, &set); err != nil {
		return nil, fmt.Errorf("%w: JWKS: %w", ErrDiscovery, err)
	}
	keys := map[string]publicKey{}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := k.publicKey()
		if err != nil {
			continue // a key we cannot use is one no accepted token can name
		}
		keys[k.Kid] = publicKey{key: pub, alg: k.Alg}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: JWKS holds no usable signing key", ErrDiscovery)
	}
	return keys, nil
}

func (k jwk) publicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err := b64int(k.N)
		if err != nil {
			return nil, err
		}
		e, err := b64int(k.E)
		if err != nil {
			return nil, err
		}
		if n.BitLen() < minRSABits || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return nil, errors.New("unacceptable RSA key")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		x, err := b64bytes(k.X)
		if err != nil {
			return nil, err
		}
		y, err := b64bytes(k.Y)
		if err != nil {
			return nil, err
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(x) != size || len(y) != size {
			return nil, errors.New("bad EC coordinate length")
		}
		// ParseUncompressedPublicKey checks the point is on the curve.
		return ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		x, err := b64bytes(k.X)
		if err != nil {
			return nil, err
		}
		if len(x) != ed25519.PublicKeySize {
			return nil, errors.New("bad Ed25519 key length")
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, fmt.Errorf("unsupported key type %q", k.Kty)
}

func b64bytes(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("missing key parameter")
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func b64int(s string) (*big.Int, error) {
	b, err := b64bytes(s)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}
