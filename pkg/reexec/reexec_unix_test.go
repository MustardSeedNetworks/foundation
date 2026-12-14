// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package reexec_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/reexec"
)

// markerEnv names the directory where the helper's first run records its PID.
const (
	markerEnv  = "REEXEC_TEST_DIR"
	markerFile = "first-pid"
)

// TestExecKeepsThePID runs the helper below in a child process. Its first run
// records its PID and re-execs; the second run must be the same PID with the
// same arguments, which is what keeps a service manager from counting a
// restart.
func TestExecKeepsThePID(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestReexecHelper$", "-test.v")
	cmd.Env = append(os.Environ(), markerEnv+"="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v\n%s", err, out)
	}
	first, err := os.ReadFile(filepath.Join(dir, markerFile))
	if err != nil {
		t.Fatalf("the first run left no PID: %v\n%s", err, out)
	}
	want := fmt.Sprintf("second run pid=%s", strings.TrimSpace(string(first)))
	if !strings.Contains(string(out), want) {
		t.Fatalf("output lacks %q:\n%s", want, out)
	}
}

func TestReexecHelper(t *testing.T) {
	dir := os.Getenv(markerEnv)
	if dir == "" {
		t.Skip("helper for TestExecKeepsThePID")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = root.Stat(markerFile); err == nil {
		fmt.Printf("second run pid=%d\n", os.Getpid())
		return
	}
	if err = root.WriteFile(markerFile, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	// Close before the exec replaces the process: the new image cannot.
	_ = root.Close()
	t.Fatal(reexec.Exec(os.Args[1:]))
}

// TestRunRestartsInPlace runs Run in a child whose first run asks for a
// restart: the second run must be the same PID, and Run then returns what
// that run returned.
func TestRunRestartsInPlace(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRunHelper$", "-test.v")
	cmd.Env = append(os.Environ(), runMarkerEnv+"="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v\n%s", err, out)
	}
	first, err := os.ReadFile(filepath.Join(dir, markerFile))
	if err != nil {
		t.Fatalf("the first run left no PID: %v\n%s", err, out)
	}
	want := fmt.Sprintf("restarted run pid=%s", strings.TrimSpace(string(first)))
	if !strings.Contains(string(out), want) {
		t.Fatalf("output lacks %q:\n%s", want, out)
	}
}

const runMarkerEnv = "REEXEC_RUN_TEST_DIR"

func TestRunHelper(t *testing.T) {
	dir := os.Getenv(runMarkerEnv)
	if dir == "" {
		t.Skip("helper for TestRunRestartsInPlace")
	}
	err := reexec.Run(os.Args[1:], func() error {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return err
		}
		defer root.Close()
		if _, err = root.Stat(markerFile); err == nil {
			fmt.Printf("restarted run pid=%d\n", os.Getpid())
			return nil
		}
		if err = root.WriteFile(markerFile, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			return err
		}
		return reexec.ErrRestart
	})
	if err != nil {
		t.Fatal(err)
	}
}
