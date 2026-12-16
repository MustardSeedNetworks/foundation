// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package supportbundle

import (
	"io/fs"
	"syscall"
)

// ownerOf returns the numeric user and group that own a file, and whether the
// platform reports them.
func ownerOf(info fs.FileInfo) (uid, gid int, known bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}
