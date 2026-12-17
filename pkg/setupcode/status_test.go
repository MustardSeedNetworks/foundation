package setupcode

import (
	"encoding/json"
	"testing"
	"time"
)

func TestPendingStatus(t *testing.T) {
	t.Parallel()
	expires := time.Date(2026, 12, 17, 10, 15, 0, 0, time.FixedZone("CET", 3600))
	got := PendingStatus(Issued{Path: "/var/lib/product/setup/setup-code", ExpiresAt: expires})
	if !got.NeedsSetup || got.DefaultUsername != DefaultUsername {
		t.Fatalf("status = %+v, want needsSetup and the default name", got)
	}
	if got.SetupCodeStep == nil || got.SetupCodeStep.File != "/var/lib/product/setup/setup-code" ||
		got.SetupCodeStep.Command == "" {
		t.Fatalf("setup code step = %+v", got.SetupCodeStep)
	}
	if !got.ExpiresAt.Equal(expires) || got.ExpiresAt.Location() != time.UTC {
		t.Fatalf("expiresAt = %v, want %v in UTC", got.ExpiresAt, expires)
	}
}

// A claimed install answers only needsSetup: the administrator's name is not
// for unauthenticated callers.
func TestClaimedStatusJSON(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(Status{NeedsSetup: false})
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"needsSetup":false}` {
		t.Fatalf("claimed status = %s", raw)
	}
}
