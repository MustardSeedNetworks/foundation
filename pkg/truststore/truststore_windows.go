// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package truststore

import (
	"context"
	"fmt"
	"os/exec"
)

const windowsStore = "Windows Certificate Store (LocalMachine\\Root)"

// installPlatform installs the cert into the LocalMachine ROOT store using
// the built-in certutil.exe. Requires an elevated shell.
func installPlatform(ctx context.Context, _ string, cd certData) (Result, error) {
	err := withTempCert(cd.pem, func(path string) error {
		cmd := exec.CommandContext(ctx, "certutil.exe", "-addstore", "Root", path)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("certutil -addstore Root: %s: %w", trimError(out), err)
		}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return Result{Stores: []string{windowsStore}}, nil
}

// uninstallPlatform removes the cert from the LocalMachine ROOT store by its
// SHA-1 thumbprint. A serial number is only unique per issuer, so deleting by
// serial could remove an unrelated certificate that happens to share it.
func uninstallPlatform(ctx context.Context, _ string, cd certData) (Result, error) {
	hash := sha1Thumbprint(cd.cert)
	cmd := exec.CommandContext(ctx, "certutil.exe", "-delstore", "Root", hash)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return Result{}, fmt.Errorf("certutil -delstore Root %s: %s: %w", hash, trimError(out), err)
	}
	return Result{Stores: []string{windowsStore}}, nil
}
