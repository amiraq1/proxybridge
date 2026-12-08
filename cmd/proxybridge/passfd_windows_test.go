//go:build windows

package main

import (
	"os"
	"testing"
)

// makePipeFD provides the --passphrase-fd payload on Windows, where syscall.Dup is not
// available: the passphrase is staged in a temporary file and its handle is passed.
func makePipeFD(t *testing.T, payload string) int {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "passphrase-*.txt")
	if err != nil {
		t.Fatalf("CreateTemp failed: %v", err)
	}
	if _, err := f.WriteString(payload); err != nil {
		t.Fatalf("write passphrase temp file: %v", err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatalf("seek passphrase temp file: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return int(f.Fd())
}
