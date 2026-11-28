// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package credstore

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestProcessTrustNamesTheProcessIdentity(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ProcessTrust()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	switch {
	case sid == sidLocalSystem && len(got.ExtraTrustedSIDs) != 0:
		t.Errorf("SYSTEM process trusts extras %v; want none", got.ExtraTrustedSIDs)
	case sid != sidLocalSystem && (len(got.ExtraTrustedSIDs) != 1 || got.ExtraTrustedSIDs[0] != sid):
		t.Errorf("ProcessTrust = %v; want [%s]", got.ExtraTrustedSIDs, sid)
	}
}
