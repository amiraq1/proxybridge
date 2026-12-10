//go:build unix

package secrets

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func lockVaultSidecar(vaultPath string, exclusive bool) (func(), error) {
	dir := filepath.Dir(vaultPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("secrets: create vault directory: %w", err)
	}
	lockPath := vaultPath + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("secrets: open vault lock: %w", err)
	}
	_ = os.Chmod(lockPath, 0o600)

	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	for {
		if err := syscall.Flock(int(f.Fd()), how); err != nil {
			if err == syscall.EINTR {
				continue
			}
			_ = f.Close()
			return nil, fmt.Errorf("secrets: flock vault: %w", err)
		}
		break
	}

	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func renameVaultFile(oldPath, newPath string) error {
	return os.Rename(oldPath, newPath)
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
