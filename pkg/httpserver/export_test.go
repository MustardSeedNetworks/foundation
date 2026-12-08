// SPDX-License-Identifier: BUSL-1.1

package httpserver

// SetVerifyDir swaps the directory-trust check and returns a restore func.
func SetVerifyDir(f func(string) error) func() {
	old := verifyDir
	verifyDir = f
	return func() { verifyDir = old }
}
