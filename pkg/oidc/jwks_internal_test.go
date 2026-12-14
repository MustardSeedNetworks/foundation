// SPDX-License-Identifier: BUSL-1.1

package oidc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"math/big"
	"testing"
)

func TestJWKPublicKey(t *testing.T) {
	t.Parallel()
	b64 := base64.RawURLEncoding.EncodeToString

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPoint, err := ec.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	ecX, ecY := ecPoint[1:33], ecPoint[33:]
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Only the modulus length is under test, so no real weak key is generated.
	smallN := new(big.Int).Lsh(big.NewInt(1), 1023)
	offCurve := make([]byte, 32)
	offCurve[31] = 1

	tests := []struct {
		name string
		key  jwk
		ok   bool
	}{
		{"EC P-256", jwk{Kty: "EC", Crv: "P-256", X: b64(ecX), Y: b64(ecY)}, true},
		{"EC point off the curve", jwk{Kty: "EC", Crv: "P-256", X: b64(offCurve), Y: b64(offCurve)}, false},
		{"EC short coordinate", jwk{Kty: "EC", Crv: "P-256", X: b64(ecX[1:]), Y: b64(ecY)}, false},
		{"EC unknown curve", jwk{Kty: "EC", Crv: "secp256k1", X: b64(ecX), Y: b64(ecY)}, false},
		{"Ed25519", jwk{Kty: "OKP", Crv: "Ed25519", X: b64(edPub)}, true},
		{"X25519 is not a signing key", jwk{Kty: "OKP", Crv: "X25519", X: b64(edPub)}, false},
		{"RSA under 2048 bits", jwk{
			Kty: "RSA", N: b64(smallN.Bytes()), E: b64(big.NewInt(65537).Bytes()),
		}, false},
		{"RSA missing exponent", jwk{Kty: "RSA", N: b64(smallN.Bytes())}, false},
		{"symmetric key", jwk{Kty: "oct"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := tt.key.publicKey(); (err == nil) != tt.ok {
				t.Fatalf("err = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}
