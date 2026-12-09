// SPDX-License-Identifier: BUSL-1.1

package reexec

// Exec reports ErrUnsupported: Windows cannot replace a running process image.
func Exec([]string) error { return ErrUnsupported }
