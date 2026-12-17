// SPDX-License-Identifier: BUSL-1.1

package recovery

import (
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/securedir"
)

// Status is the body of GET /api/v1/recovery/status in every product. The
// token itself is never returned: TokenStep says how to read it on the host.
type Status struct {
	Active      bool                `json:"active"`
	TriggerStep *securedir.HostStep `json:"triggerStep,omitempty"`
	TokenStep   *securedir.HostStep `json:"tokenStep,omitempty"`
	ExpiresAt   *time.Time          `json:"expiresAt,omitempty"`
}

// CompleteRequest is the body of POST /api/v1/recovery/complete in every
// product.
type CompleteRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

// Status polls for the trigger and reports recovery for a claimed install:
// always the step that asks for a token, and the token's step and expiry
// while one is outstanding. An unclaimed install has nothing to recover and
// answers Status{} without calling this.
func (m *Manager) Status() (Status, error) {
	trigger := securedir.CreateStep(m.trigger)
	status := Status{Active: false, TriggerStep: &trigger, TokenStep: nil, ExpiresAt: nil}
	if _, _, err := m.Poll(); err != nil {
		return status, err
	}
	issued, live := m.Outstanding()
	if !live {
		return status, nil
	}
	token := securedir.ReadStep(issued.Path)
	expires := issued.ExpiresAt.UTC()
	status.Active, status.TokenStep, status.ExpiresAt = true, &token, &expires
	return status, nil
}
