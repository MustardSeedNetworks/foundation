// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package nl80211

import "github.com/mdlayher/genetlink"

func dialGenl() (genlConn, error) {
	conn, err := genetlink.Dial(nil)
	if err != nil {
		return nil, err
	}
	return conn, nil
}
