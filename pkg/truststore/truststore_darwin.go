// SPDX-License-Identifier: BUSL-1.1

//go:build darwin

package truststore

import (
	"context"
	"fmt"
	"os/exec"
)

// systemKeychain is the macOS system-wide keychain that ships trusted roots
// for the whole machine. Adding a cert here is equivalent to a system admin
// dropping it into Keychain Access → System → Certificates and marking it
// "Always Trust" for SSL.
const systemKeychain = "/Library/Keychains/System.keychain"

const darwinStore = "macOS System Keychain (" + systemKeychain + ")"

func installPlatform(ctx context.Context, _ string, cd certData) (Result, error) {
	// `security add-trusted-cert -d -k <keychain> <cert>` installs the cert
	// and applies SSL trust. Requires root (the binary is meant to be run
	// under sudo) — security(1) will prompt otherwise.
	err := withTempCert(cd.pem, func(path string) error {
		cmd := exec.CommandContext(ctx, "security",
			"add-trusted-cert", "-d", "-r", "trustRoot",
			"-k", systemKeychain, path)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("security add-trusted-cert: %s: %w", trimError(out), err)
		}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return Result{Stores: []string{darwinStore}}, nil
}

// uninstallPlatform drops the admin trust settings for exactly this
// certificate (remove-trusted-cert matches on the certificate data), then
// deletes it from the keychain by SHA-1 hash, never by name: another
// certificate with the same common name must survive.
func uninstallPlatform(ctx context.Context, _ string, cd certData) (Result, error) {
	err := withTempCert(cd.pem, func(path string) error {
		cmd := exec.CommandContext(ctx, "security", "remove-trusted-cert", "-d", path)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("security remove-trusted-cert: %s: %w", trimError(out), err)
		}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	hash := sha1Thumbprint(cd.cert)
	cmd := exec.CommandContext(ctx, "security", "delete-certificate", "-Z", hash, "-t", systemKeychain)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return Result{}, fmt.Errorf("security delete-certificate -Z %s: %s: %w", hash, trimError(out), err)
	}
	return Result{Stores: []string{darwinStore}}, nil
}
