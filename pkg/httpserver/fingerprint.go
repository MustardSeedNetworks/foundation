// SPDX-License-Identifier: BUSL-1.1

package httpserver

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// errNoCertificateBlock is returned when PEM data holds no CERTIFICATE block.
var errNoCertificateBlock = errors.New("no CERTIFICATE block in PEM data")

// Fingerprint is the SHA-256 of a DER certificate as colon-separated uppercase
// hex pairs, the form browsers and `openssl x509 -fingerprint -sha256` show.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	pairs := make([]string, len(sum))
	for i, b := range sum {
		pairs[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(pairs, ":")
}

// FingerprintPEM fingerprints the first CERTIFICATE block in pemData, after
// confirming it parses as an X.509 certificate.
func FingerprintPEM(pemData []byte) (string, error) {
	for rest := pemData; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return "", errNoCertificateBlock
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", fmt.Errorf("parse certificate: %w", err)
		}
		return Fingerprint(block.Bytes), nil
	}
}

// FingerprintFile fingerprints the first certificate in the PEM file at path,
// the certificate a listener built from that file serves.
func FingerprintFile(path string) (string, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", fmt.Errorf("read certificate: %w", err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		return "", fmt.Errorf("read certificate: %w", err)
	}
	return FingerprintPEM(data)
}

// FingerprintCache memoises [FingerprintFile] for one path so a frequently
// polled /__version does not re-read the disk. The certificate is not rotated
// under a running listener (a restart reads it afresh), so a hit stays valid; a
// different path is a miss. The zero value is ready to use and safe for
// concurrent use.
type FingerprintCache struct {
	mu          sync.RWMutex
	path        string
	fingerprint string
}

// Get returns the fingerprint of the certificate at path. An empty path yields
// an empty fingerprint and no error, for a server with no certificate. Errors
// are not cached.
func (c *FingerprintCache) Get(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	c.mu.RLock()
	if c.path == path && c.fingerprint != "" {
		fp := c.fingerprint
		c.mu.RUnlock()
		return fp, nil
	}
	c.mu.RUnlock()

	fp, err := FingerprintFile(path)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.path, c.fingerprint = path, fp
	c.mu.Unlock()
	return fp, nil
}
