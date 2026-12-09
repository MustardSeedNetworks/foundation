// SPDX-License-Identifier: BUSL-1.1

//go:build !darwin && !linux

package license

// getCPUSerial has no stable machine identity to read on this platform.
func getCPUSerial() (string, error) {
	return unknownSerial, nil
}
