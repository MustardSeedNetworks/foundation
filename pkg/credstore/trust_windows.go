// SPDX-License-Identifier: BUSL-1.1

package credstore

import (
	"fmt"

	"golang.org/x/sys/windows"

	"github.com/MustardSeedNetworks/foundation/pkg/securedir"
)

func processTrust() (securedir.Options, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return securedir.Options{}, fmt.Errorf("credstore: read process identity: %w", err)
	}
	return trustForSID(user.User.Sid.String()), nil
}
