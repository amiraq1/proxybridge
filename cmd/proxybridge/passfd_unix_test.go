//go:build !windows

package main

import (
	"os"
	"syscall"
	"testing"
)

// makePipeFD stages a passphrase on a pipe and returns a duplicated descriptor so the
// CLI can read it through --passphrase-fd.
func makePipeFD(t *testing.T, payload string) int {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe failed: %v", err)
	}
	if _, err := w.WriteString(payload); err != nil {
		_ = r.Close()
		_ = w.Close()
		t.Fatalf("pipe write failed: %v", err)
	}
	_ = w.Close()
	dupFD, err := syscall.Dup(int(r.Fd()))
	_ = r.Close()
	if err != nil {
		t.Fatalf("syscall.Dup failed: %v", err)
	}
	return dupFD
}
