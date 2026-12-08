// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package truststore_test

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/truststore"
)

// A FIFO planted as the record must not block the uninstall that reads it.
func TestRecordRefusesAFIFO(t *testing.T) {
	record := truststore.Record{Dir: filepath.Join(realTempDir(t), "trust")}
	pem, err := os.ReadFile(makeFixtureCert(t))
	if err != nil {
		t.Fatal(err)
	}
	if err = record.Write(pem); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(record.Dir, "trusted-root.crt")
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, found, readErr := record.Read(acceptAll); found || !errors.Is(readErr, truststore.ErrRecordRefused) {
		t.Fatalf("Read() of a FIFO = found %v, %v; want ErrRecordRefused", found, readErr)
	}
}
