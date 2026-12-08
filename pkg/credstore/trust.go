// SPDX-License-Identifier: BUSL-1.1

package credstore

import "github.com/MustardSeedNetworks/foundation/pkg/securedir"

const sidLocalSystem = "S-1-5-18"

// ProcessTrust is the securedir.Options for the identity this process runs as,
// to pass as Options.Trust. On unix securedir already trusts root and the
// effective user, so it is the zero value. On Windows it is the zero value when
// the process is SYSTEM and otherwise adds the process's own SID, which covers
// a service under a virtual or service account and a foreground run by a user.
func ProcessTrust() (securedir.Options, error) { return processTrust() }

func trustForSID(sid string) securedir.Options {
	if sid == sidLocalSystem {
		return securedir.Options{}
	}
	return securedir.Options{ExtraTrustedSIDs: []string{sid}}
}
