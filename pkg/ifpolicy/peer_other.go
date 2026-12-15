// SPDX-License-Identifier: BUSL-1.1

//go:build !linux

package ifpolicy

import (
	"errors"
	"net"
)

// peerCredentials refuses every peer: the helper exists for a Linux package's
// unprivileged daemon. A daemon that runs privileged writes the file itself.
func peerCredentials(*net.UnixConn) (Peer, error) {
	return Peer{}, errors.New("the approval helper runs only on Linux")
}
