// SPDX-License-Identifier: BUSL-1.1

package redact_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/redact"
)

func jsonLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(redact.NewHandler(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
}

func decode(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatalf("decode %q: %v", buf.String(), err)
	}
	return record
}

// secretValuer renders a secret only when the handler resolves it.
type secretValuer struct{}

func (secretValuer) LogValue() slog.Value { return slog.StringValue("password=lazy-secret") }

func TestHandlerRedactsEveryValueKind(t *testing.T) {
	var buf bytes.Buffer
	jsonLogger(&buf).Info("login failed password=secret123",
		"username", "john",
		"password", "mysecretpass",
		"session_id", "s-123",
		"token", "bearer abc123",
		"header", "Bearer abc123token",
		"err", errors.New("authentication failed: password=secret456"),
		"nilErr", error(nil),
		"headers", http.Header{"Authorization": {"Bearer t0k"}, "Accept": {"*/*"}},
		"fields", map[string]any{"api_key": "k1", "user": "alice"},
		"labels", map[string]string{"secret": "k2", "note": "pin=9999"},
		"lazy", secretValuer{},
		slog.Group("auth_data", "user", "alice", "token", "secret-token"),
		slog.Group("request", "user", "alice", "pass", slog.String("password", "nested-secret")),
		"tokenCount", 3,
		"tokenPresent", true,
		"count", 42,
	)
	out := buf.String()
	for _, leak := range []string{
		"secret123", "mysecretpass", "s-123", "abc123", "secret456", "t0k", "k1", "k2", "9999",
		"lazy-secret", "secret-token", "nested-secret",
	} {
		if strings.Contains(out, leak) {
			t.Errorf("record leaks %q: %s", leak, out)
		}
	}

	record := decode(t, &buf)
	want := map[string]any{
		"msg":          "login failed password=[REDACTED]",
		"username":     "john",
		"password":     redact.Placeholder,
		"header":       "Bearer [REDACTED]",
		"err":          "authentication failed: password=[REDACTED]",
		"lazy":         "password=[REDACTED]",
		"auth_data":    redact.Placeholder,
		"tokenCount":   float64(3),
		"tokenPresent": true,
		"count":        float64(42),
	}
	for k, v := range want {
		if record[k] != v {
			t.Errorf("%s = %#v, want %#v", k, record[k], v)
		}
	}
	if headers := record["headers"].(map[string]any); headers["Accept"] != "*/*" {
		t.Errorf("headers = %v, want Accept kept", headers)
	}
	if fields := record["fields"].(map[string]any); fields["user"] != "alice" {
		t.Errorf("fields = %v, want user kept", fields)
	}
	if request := record["request"].(map[string]any); request["user"] != "alice" {
		t.Errorf("request = %v, want user kept", request)
	}
}

func TestHandlerRedactsWithAttrsAndKeepsGroups(t *testing.T) {
	var buf bytes.Buffer
	logger := jsonLogger(&buf).With("api_key", "with-secret", "component", "server").
		WithGroup("req").With("auth", "with-auth")
	logger.Info("done", "path", "/x", "cookie", "c=1")

	out := buf.String()
	for _, leak := range []string{"with-secret", "with-auth", "c=1"} {
		if strings.Contains(out, leak) {
			t.Errorf("record leaks %q: %s", leak, out)
		}
	}
	record := decode(t, &buf)
	if record["component"] != "server" {
		t.Errorf("component = %v", record["component"])
	}
	if req := record["req"].(map[string]any); req["path"] != "/x" {
		t.Errorf("req = %v, want path under the group", req)
	}
}

// A record the handler passes on is redacted once more harmlessly: a cause
// scrubbed before logging comes out the same.
func TestHandlerIsIdempotentOnScrubbedText(t *testing.T) {
	var buf bytes.Buffer
	scrubbed := redact.Cause("agent refused password hunter2 with Bearer abc")
	jsonLogger(&buf).Error(scrubbed, "cause", scrubbed)
	record := decode(t, &buf)
	if record["msg"] != scrubbed || record["cause"] != scrubbed {
		t.Errorf("handler changed scrubbed text %q: %v", scrubbed, record)
	}
}

func TestHandlerEnabledFollowsTheInnerHandler(t *testing.T) {
	h := redact.NewHandler(slog.NewTextHandler(&bytes.Buffer{}, &slog.HandlerOptions{Level: slog.LevelWarn}))
	if h.Enabled(context.Background(), slog.LevelInfo) || !h.Enabled(context.Background(), slog.LevelError) {
		t.Error("Enabled does not follow the inner handler's level")
	}
}

func TestAttrKeepsScalarValues(t *testing.T) {
	now := time.Now()
	for _, a := range []slog.Attr{
		slog.Int("count", 42), slog.Int64("size", 1024), slog.Float64("rate", 3.14),
		slog.Bool("enabled", true), slog.Duration("elapsed", time.Second), slog.Time("timestamp", now),
		slog.Uint64("session_count", 7),
	} {
		if got := redact.Attr(a); !got.Equal(a) {
			t.Errorf("Attr(%v) = %v, want it unchanged", a, got)
		}
	}
}

func TestHandlerIsSafeForConcurrentUse(t *testing.T) {
	var (
		mu  sync.Mutex
		buf bytes.Buffer
	)
	logger := slog.New(redact.NewHandler(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}), nil)))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { logger.Info("x", "password", "concurrent-secret") })
	}
	wg.Wait()
	if strings.Contains(buf.String(), "concurrent-secret") {
		t.Errorf("leak under concurrency: %s", buf.String())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
