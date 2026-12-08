// SPDX-License-Identifier: BUSL-1.1

package lockout

import "context"

// AcquireVerifyForTest takes a hashing slot without running a password check,
// so tests can hold slots open.
func (g *Guard) AcquireVerifyForTest(ctx context.Context, client string) (func(), error) {
	return g.gate.acquire(ctx, client)
}
