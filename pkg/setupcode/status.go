// SPDX-License-Identifier: BUSL-1.1

package setupcode

import (
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/securedir"
)

// DefaultUsername is the administrator name the setup page and
// `<product> setup` offer until the operator picks another.
const DefaultUsername = "admin"

// Status is the body of GET /api/v1/setup/status in every product. While
// setup is pending it says how an administrator on the host reads the code;
// once claimed it is just {"needsSetup": false}, so an unauthenticated caller
// never learns the administrator's name.
type Status struct {
	NeedsSetup      bool                `json:"needsSetup"`
	DefaultUsername string              `json:"defaultUsername,omitempty"`
	SetupCodeStep   *securedir.HostStep `json:"setupCodeStep,omitempty"`
	ExpiresAt       *time.Time          `json:"expiresAt,omitempty"`
}

// CompleteRequest is the body of POST /api/v1/setup/complete in every
// product. Code is checked first; Username follows credstore.ValidateUsername.
type CompleteRequest struct {
	Code     string `json:"code"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// PendingStatus is the status of an unclaimed install whose outstanding code
// is issued.
func PendingStatus(issued Issued) Status {
	step := securedir.ReadStep(issued.Path)
	expires := issued.ExpiresAt.UTC()
	return Status{NeedsSetup: true, DefaultUsername: DefaultUsername, SetupCodeStep: &step, ExpiresAt: &expires}
}
