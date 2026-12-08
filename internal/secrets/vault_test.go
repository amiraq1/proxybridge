package secrets_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proxybridge/internal/secrets"
)

func TestVaultStoreRoundTripPermissionsAndWrongPassphrase(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "sub", "vault.enc")

	store := secrets.NewVaultStore(vaultPath)
	if store.Backend() != secrets.BackendLocalVault {
		t.Fatalf("unexpected backend: %s", store.Backend())
	}

	initDone, err := store.IsInitialized(ctx)
	if err != nil {
		t.Fatalf("IsInitialized error: %v", err)
	}
	if initDone {
		t.Fatal("expected uninitialized vault")
	}

	pass := []byte("correct-horse-battery-staple")
	if err := store.Init(ctx, pass); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	// Verify 0700 dir and 0600 file permissions.
	dirInfo, err := os.Stat(filepath.Dir(vaultPath))
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected dir mode 0700, got %o", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(vaultPath)
	if err != nil {
		t.Fatalf("stat vault file: %v", err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected vault mode 0600, got %o", fileInfo.Mode().Perm())
	}

	secretVal := []byte("super-secret-token-value-12345")
	if err := store.Set(ctx, "provider/p1/operator", secretVal); err != nil {
		t.Fatalf("Set failed: %v", err)
	}

	// Verify ciphertext on disk does not contain plaintext.
	rawDisk, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read raw vault: %v", err)
	}
	if strings.Contains(string(rawDisk), string(secretVal)) {
		t.Fatal("vault file on disk contains plaintext secret!")
	}

	// Lock rejects access.
	if err := store.Lock(); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}
	if store.IsUnlocked() {
		t.Fatal("expected locked vault")
	}
	if _, err := store.Get(ctx, "provider/p1/operator"); !errors.Is(err, secrets.ErrVaultLocked) {
		t.Fatalf("expected ErrVaultLocked, got %v", err)
	}

	// Re-open with wrong passphrase must fail.
	store2 := secrets.NewVaultStore(vaultPath)
	if err := store2.Unlock(ctx, []byte("wrong-passphrase")); !errors.Is(err, secrets.ErrInvalidPassphrase) {
		t.Fatalf("expected ErrInvalidPassphrase, got %v", err)
	}

	// Unlock with correct passphrase and read back.
	if err := store2.Unlock(ctx, pass); err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	got, err := store2.Get(ctx, "provider/p1/operator")
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if !bytes.Equal(got, secretVal) {
		t.Fatalf("secret mismatch: got %q", string(got))
	}

	keys, err := store2.ListKeys(ctx, "provider/")
	if err != nil || len(keys) != 1 || keys[0].Key != "provider/p1/operator" {
		t.Fatalf("unexpected ListKeys result: %+v, err=%v", keys, err)
	}

	// Rotate master key and verify old passphrase fails while new succeeds.
	newPass := []byte("rotated-passphrase-999")
	if err := store2.RotateMasterKey(ctx, []byte("bad-old"), newPass); !errors.Is(err, secrets.ErrInvalidPassphrase) {
		t.Fatalf("expected ErrInvalidPassphrase on bad old passphrase, got %v", err)
	}
	if err := store2.RotateMasterKey(ctx, pass, newPass); err != nil {
		t.Fatalf("RotateMasterKey failed: %v", err)
	}

	store3 := secrets.NewVaultStore(vaultPath)
	if err := store3.Unlock(ctx, pass); !errors.Is(err, secrets.ErrInvalidPassphrase) {
		t.Fatalf("old passphrase should fail after rotation, got %v", err)
	}
	if err := store3.Unlock(ctx, newPass); err != nil {
		t.Fatalf("new passphrase failed after rotation: %v", err)
	}
	gotAfterRotate, err := store3.Get(ctx, "provider/p1/operator")
	if err != nil || !bytes.Equal(gotAfterRotate, secretVal) {
		t.Fatalf("secret mismatch after rotation: got %q, err=%v", string(gotAfterRotate), err)
	}

	if err := store3.Delete(ctx, "provider/p1/operator"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := store3.Get(ctx, "provider/p1/operator"); !errors.Is(err, secrets.ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound after delete, got %v", err)
	}
}
