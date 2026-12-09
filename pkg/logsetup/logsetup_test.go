// SPDX-License-Identifier: BUSL-1.1

package logsetup_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/logsetup"
)

func TestParseLevel(t *testing.T) {
	tests := []struct {
		in   string
		want slog.Level
	}{
		{"", slog.LevelInfo},
		{"debug", slog.LevelDebug},
		{"DEBUG", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{" Info ", slog.LevelInfo},
		{"warn", slog.LevelWarn},
		{"warning", slog.LevelWarn},
		{"WARNING", slog.LevelWarn},
		{"error", slog.LevelError},
		{"info+2", slog.LevelInfo + 2},
	}
	for _, tt := range tests {
		got, err := logsetup.ParseLevel(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("ParseLevel(%q) = %v, %v; want %v", tt.in, got, err, tt.want)
		}
	}
	for _, bad := range []string{"verbose", "trace", "5"} {
		if _, err := logsetup.ParseLevel(bad); err == nil || !strings.Contains(err.Error(), bad) {
			t.Errorf("ParseLevel(%q) error = %v, want one naming the value", bad, err)
		}
	}
}

func TestParseFormat(t *testing.T) {
	for in, want := range map[string]logsetup.Format{"": logsetup.Text, "text": logsetup.Text, "JSON": logsetup.JSON} {
		got, err := logsetup.ParseFormat(in)
		if err != nil || got != want {
			t.Errorf("ParseFormat(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := logsetup.ParseFormat("xml"); err == nil {
		t.Error("ParseFormat(xml) accepted it")
	}
}

func TestNewHandlerEncodesAndRedacts(t *testing.T) {
	var buf bytes.Buffer
	slog.New(logsetup.NewHandler(&buf, logsetup.JSON, nil)).Info("hello", "password", "hunter2", "user", "bob")
	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatalf("JSON handler wrote %q: %v", buf.String(), err)
	}
	if record["password"] != "[REDACTED]" || record["user"] != "bob" {
		t.Errorf("record = %v", record)
	}

	buf.Reset()
	opts := &slog.HandlerOptions{Level: slog.LevelWarn}
	logger := slog.New(logsetup.NewHandler(&buf, logsetup.Text, opts))
	logger.Info("dropped")
	logger.Warn("kept", "token", "abc")
	out := buf.String()
	if strings.Contains(out, "dropped") || !strings.Contains(out, "level=WARN msg=kept token=[REDACTED]") {
		t.Errorf("text handler wrote %q", out)
	}
}

func TestEncoderDoesNotRedact(t *testing.T) {
	var buf bytes.Buffer
	slog.New(logsetup.Encoder(&buf, logsetup.Text, nil)).Info("x", "password", "kept")
	if !strings.Contains(buf.String(), "password=kept") {
		t.Errorf("Encoder redacted on its own: %q", buf.String())
	}
}
