package recovery

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestStatus(t *testing.T) {
	t.Parallel()
	m := newManager(t, DefaultTTL)

	idle, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	if idle.Active || idle.TokenStep != nil || idle.ExpiresAt != nil {
		t.Fatalf("idle status = %+v, want only the trigger step", idle)
	}
	if idle.TriggerStep == nil || idle.TriggerStep.File != m.TriggerPath() {
		t.Fatalf("trigger step = %+v, want file %s", idle.TriggerStep, m.TriggerPath())
	}

	touch(t, m.TriggerPath())
	active, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	issued, live := m.Outstanding()
	if !live || !active.Active || active.TokenStep == nil || active.TokenStep.File != issued.Path {
		t.Fatalf("after the trigger: status = %+v, outstanding %+v", active, issued)
	}
	if !active.ExpiresAt.Equal(issued.ExpiresAt) || active.ExpiresAt.Location() != time.UTC {
		t.Fatalf("expiresAt = %v, want %v in UTC", active.ExpiresAt, issued.ExpiresAt)
	}

	again, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	if !again.Active || again.TokenStep.File != issued.Path {
		t.Fatalf("a second status call must keep reporting the outstanding token: %+v", again)
	}

	raw, err := json.Marshal(again)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"active":true`, `"triggerStep":`, `"tokenStep":`, `"expiresAt":`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("status JSON %s lacks %s", raw, key)
		}
	}
}
