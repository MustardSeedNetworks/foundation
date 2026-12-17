// SPDX-License-Identifier: BUSL-1.1

//go:build !linux

package nl80211

func dialGenl() (genlConn, error) { return nil, ErrUnsupported }
