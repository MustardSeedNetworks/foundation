// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package supportbundle_test

import (
	"io/fs"
	"syscall"
)

func ownerUID(info fs.FileInfo) int { return int(info.Sys().(*syscall.Stat_t).Uid) }
