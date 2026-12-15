// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package ifpolicy

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerCredentials is SO_PEERCRED: the uid and pid the kernel recorded for the
// process that connected, which the peer cannot choose.
func peerCredentials(conn *net.UnixConn) (Peer, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var cred *unix.Ucred
	var credErr error
	if err = raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return Peer{}, err
	}
	if credErr != nil {
		return Peer{}, credErr
	}
	return Peer{UID: cred.Uid, PID: cred.Pid}, nil
}
