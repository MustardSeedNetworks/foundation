// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package classify

import (
	"errors"
	"syscall"
)

func kindOfErrno(err error) kind {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return kindNone
	}
	switch errno {
	case syscall.EADDRINUSE:
		return kindAddrInUse
	case syscall.EADDRNOTAVAIL:
		return kindAddrNotAvail
	case syscall.EROFS:
		return kindReadOnly
	case syscall.EACCES, syscall.EPERM:
		return kindPermission
	case syscall.ENODEV, syscall.ENXIO:
		return kindNoDevice
	case syscall.ECONNREFUSED:
		return kindRefused
	case syscall.ENETUNREACH, syscall.EHOSTUNREACH:
		return kindUnreachable
	case syscall.ETIMEDOUT:
		return kindTimeout
	case syscall.ENOENT:
		return kindNotExist
	}
	return kindNone
}
