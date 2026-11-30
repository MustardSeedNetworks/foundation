// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package classify

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

// Windows reports sockets with WSA codes and files with ERROR_ codes; the
// POSIX-named syscall constants exist on Windows but nothing returns them.
func kindOfErrno(err error) kind {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return kindNone
	}
	switch errno {
	case windows.WSAEADDRINUSE:
		return kindAddrInUse
	case windows.WSAEADDRNOTAVAIL:
		return kindAddrNotAvail
	case windows.ERROR_WRITE_PROTECT:
		return kindReadOnly
	case windows.WSAEACCES, windows.ERROR_ACCESS_DENIED:
		return kindPermission
	case windows.WSAECONNREFUSED:
		return kindRefused
	case windows.WSAENETUNREACH, windows.WSAEHOSTUNREACH:
		return kindUnreachable
	case windows.WSAETIMEDOUT:
		return kindTimeout
	case windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND:
		return kindNotExist
	}
	return kindNone
}
