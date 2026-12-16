// SPDX-License-Identifier: BUSL-1.1

//go:build !unix

package supportbundle

import "io/fs"

// ownerOf reports no owner: a Windows file takes its directory's ACL, so there
// is no numeric owner to compare or hand over.
func ownerOf(fs.FileInfo) (uid, gid int, known bool) { return 0, 0, false }
