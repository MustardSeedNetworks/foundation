// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package httpserver

// programData is only meaningful on Windows.
func programData() string { return "" }
