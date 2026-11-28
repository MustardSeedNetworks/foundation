// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package credstore

import "github.com/MustardSeedNetworks/foundation/pkg/securedir"

func processTrust() (securedir.Options, error) { return securedir.Options{}, nil }
