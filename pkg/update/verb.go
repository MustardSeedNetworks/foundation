// SPDX-License-Identifier: BUSL-1.1

package update

import (
	"errors"
	"time"
)

// Trigger is why a scheduled run of the update verb installs.
type Trigger string

// The triggers Due reports.
const (
	// TriggerNone means nothing is due: the verb exits before any network call.
	TriggerNone Trigger = ""
	// TriggerRequest is an administrator's Install button.
	TriggerRequest Trigger = "request"
	// TriggerAutomatic is the automatic install opt-in.
	TriggerAutomatic Trigger = "automatic"
)

// Due decides, from the data directory alone, whether a scheduled run of the
// verb installs. It takes a waiting install request, so a request causes at
// most one attempt. A request is honoured only while the operator still lets
// the product call out: one left behind after checking was turned off is
// dropped, and dropped reports that.
func Due(dataDir string) (trigger Trigger, settings Settings, dropped bool, err error) {
	// The request is taken first, so a settings file the verb cannot read
	// still consumes it: otherwise a trigger that fires while the file exists
	// would run the verb in a loop.
	_, requested, err := TakeRequest(dataDir)
	if err != nil {
		return TriggerNone, Settings{}, false, err
	}
	settings, err = LoadSettings(dataDir)
	if err != nil {
		return TriggerNone, Settings{}, requested, err
	}
	switch {
	case requested && settings.CallsOut():
		return TriggerRequest, settings, false, nil
	case settings.Automatic:
		return TriggerAutomatic, settings, requested, nil
	default:
		return TriggerNone, settings, requested, nil
	}
}

// StatusFor is the record of an attempt from running to the version it
// installed, given the updater's result.
func StatusFor(at time.Time, running, installed string, err error) Status {
	st := Status{At: at.UTC(), From: running, To: installed, Outcome: OutcomeInstalled}
	switch {
	case err == nil:
	case errors.Is(err, ErrNotNewer):
		st.Outcome = OutcomeUpToDate
	case errors.Is(err, ErrRunActive):
		st.Outcome = OutcomeRunActive
	case errors.Is(err, ErrRolledBack):
		st.Outcome = OutcomeRolledBack
	default:
		st.Outcome = OutcomeFailed
	}
	if err != nil {
		st.Error = err.Error()
	}
	return st
}
