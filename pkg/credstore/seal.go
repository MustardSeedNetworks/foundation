// SPDX-License-Identifier: BUSL-1.1

package credstore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
)

const (
	keyBytes   = 32
	keyIDBytes = 8
	keyVersion = 1

	sealedVersion = 1
	// headerBytes is the tag, version byte and key ID: everything before the
	// nonce, and all of it authenticated.
	headerBytes = len(sealTag) + 1 + keyIDBytes
)

// sealTag opens every sealed file so a stray file is refused by its first
// bytes before any key is tried.
const sealTag = "MSNCRED"

// key is one data-encryption key and the ID the sealed file uses to name it.
type key struct {
	ID    []byte `json:"id"`
	Bytes []byte `json:"key"`
}

// keyring is the content of credential.key: the key new writes use and, only
// while a rotation is in flight, the key the previous write used.
type keyring struct {
	Version  int  `json:"version"`
	Current  key  `json:"current"`
	Previous *key `json:"previous,omitempty"`
}

func newKey() (key, error) {
	k := key{ID: make([]byte, keyIDBytes), Bytes: make([]byte, keyBytes)}
	if _, err := rand.Read(k.ID); err != nil {
		return key{}, fmt.Errorf("credstore: generate key: %w", err)
	}
	if _, err := rand.Read(k.Bytes); err != nil {
		return key{}, fmt.Errorf("credstore: generate key: %w", err)
	}
	return k, nil
}

func (k key) valid() bool { return len(k.ID) == keyIDBytes && len(k.Bytes) == keyBytes }

func (r keyring) find(id []byte) (key, bool) {
	if bytes.Equal(r.Current.ID, id) {
		return r.Current, true
	}
	if r.Previous != nil && bytes.Equal(r.Previous.ID, id) {
		return *r.Previous, true
	}
	return key{}, false
}

func (r keyring) encode() ([]byte, error) {
	r.Version = keyVersion
	out, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("credstore: encode key file: %w", err)
	}
	return out, nil
}

func decodeKeyring(data []byte) (keyring, error) {
	var r keyring
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return keyring{}, fmt.Errorf("%w: key file: %w", ErrCorrupt, err)
	}
	if r.Version != keyVersion || !r.Current.valid() || (r.Previous != nil && !r.Previous.valid()) {
		return keyring{}, fmt.Errorf("%w: key file", ErrCorrupt)
	}
	return r, nil
}

func newGCM(k key) (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.Bytes)
	if err != nil {
		return nil, fmt.Errorf("credstore: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("credstore: cipher: %w", err)
	}
	return gcm, nil
}

// seal returns tag | version | key ID | nonce | ciphertext+tag. The header is
// the additional authenticated data.
func seal(k key, plain []byte) ([]byte, error) {
	gcm, err := newGCM(k)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, headerBytes+gcm.NonceSize()+len(plain)+gcm.Overhead())
	out = append(out, sealTag...)
	out = append(out, sealedVersion)
	out = append(out, k.ID...)
	header := out[:headerBytes:headerBytes]
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("credstore: generate nonce: %w", err)
	}
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plain, header), nil
}

// open authenticates and decrypts a sealed file. A key ID the ring does not
// hold is ErrKeyMissing; anything else wrong is ErrCorrupt.
func open(ring keyring, sealed []byte) ([]byte, error) {
	if len(sealed) < headerBytes || string(sealed[:len(sealTag)]) != sealTag || sealed[len(sealTag)] != sealedVersion {
		return nil, fmt.Errorf("%w: not a sealed credential file", ErrCorrupt)
	}
	k, ok := ring.find(sealed[len(sealTag)+1 : headerBytes])
	if !ok {
		return nil, ErrKeyMissing
	}
	gcm, err := newGCM(k)
	if err != nil {
		return nil, err
	}
	if len(sealed) < headerBytes+gcm.NonceSize()+gcm.Overhead() {
		return nil, fmt.Errorf("%w: truncated", ErrCorrupt)
	}
	nonce := sealed[headerBytes : headerBytes+gcm.NonceSize()]
	plain, err := gcm.Open(nil, nonce, sealed[headerBytes+gcm.NonceSize():], sealed[:headerBytes])
	if err != nil {
		return nil, fmt.Errorf("%w: authentication failed", ErrCorrupt)
	}
	return plain, nil
}
