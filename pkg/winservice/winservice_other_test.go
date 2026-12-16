// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package winservice

import (
	"context"
	"errors"
	"testing"
)

func TestUnsupportedOffWindows(t *testing.T) {
	t.Parallel()
	var s Service
	_, installErr := s.Install()
	_, statusErr := s.Status()
	runErr := s.Run(func() (func(context.Context) error, error) { return nil, nil })
	for name, err := range map[string]error{
		"Install":   installErr,
		"Start":     s.Start(),
		"Stop":      s.Stop(),
		"Status":    statusErr,
		"Uninstall": s.Uninstall(),
		"Run":       runErr,
	} {
		if !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s() = %v, want ErrUnsupported", name, err)
		}
	}
}
