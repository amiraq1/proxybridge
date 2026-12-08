package secrets_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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

	// Verify 0700 dir and 0600 file permissions. Windows does not apply POSIX mode bits
	// (os.Chmod only toggles the read-only flag), so the assertion is POSIX-only.
	dirInfo, err := os.Stat(filepath.Dir(vaultPath))
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	fileInfo, err := os.Stat(vaultPath)
	if err != nil {
		t.Fatalf("stat vault file: %v", err)
	}
	if runtime.GOOS != "windows" {
		if dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("expected dir mode 0700, got %o", dirInfo.Mode().Perm())
		}
		if fileInfo.Mode().Perm() != 0o600 {
			t.Fatalf("expected vault mode 0600, got %o", fileInfo.Mode().Perm())
		}
	} else if fileInfo.IsDir() {
		t.Fatalf("vault path must be a regular file")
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

func TestVaultHardeningCorruptionAndMultiStoreConcurrency(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	pass := []byte("hardening-pass-42")

	// 1. 0-byte empty vault file must not be treated as initialized and Init must recover cleanly.
	zeroPath := filepath.Join(dir, "zero.enc")
	if err := os.WriteFile(zeroPath, nil, 0o600); err != nil {
		t.Fatalf("write zero file: %v", err)
	}
	zeroStore := secrets.NewVaultStore(zeroPath)
	initDone, err := zeroStore.IsInitialized(ctx)
	if err != nil || initDone {
		t.Fatalf("expected 0-byte file uninitialized, got initDone=%v err=%v", initDone, err)
	}
	if err := zeroStore.Init(ctx, pass); err != nil {
		t.Fatalf("Init over 0-byte file failed: %v", err)
	}

	// 2. Corrupt, truncated, unknown-field, invalid-KDF, and oversized vault files must fail cleanly.
	badFiles := map[string][]byte{
		"truncated.enc":     []byte(`{"version":1,"cipher":"xchacha20poly1305"`),
		"unknown_field.enc": []byte(`{"version":1,"kdf":"argon2id","kdf_params":{"time":3,"memory_kib":65536,"threads":4,"key_len":32},"cipher":"xchacha20poly1305","salt":"AAAA","nonce":"AAAA","ciphertext":"AAAA","rogue":true}`),
		"bad_kdf.enc":       []byte(`{"version":1,"kdf":"argon2id","kdf_params":{"time":0,"memory_kib":65536,"threads":4,"key_len":32},"cipher":"xchacha20poly1305","salt":"AAAAAAAAAAAAAAAAAAAAAA==","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","ciphertext":"AAAA"}`),
		"oversized.enc":     bytes.Repeat([]byte("A"), (16<<20)+16),
	}
	for name, content := range badFiles {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		st := secrets.NewVaultStore(p)
		if err := st.Unlock(ctx, pass); err == nil {
			t.Fatalf("%s: expected Unlock failure on invalid vault file", name)
		}
	}

	// 3. Multi-store concurrent Set/Get must reload from disk under advisory lock without lost updates.
	sharedPath := filepath.Join(dir, "shared.enc")
	s1 := secrets.NewVaultStore(sharedPath)
	if err := s1.Init(ctx, pass); err != nil {
		t.Fatalf("shared Init failed: %v", err)
	}
	s2 := secrets.NewVaultStore(sharedPath)
	if err := s2.Unlock(ctx, pass); err != nil {
		t.Fatalf("shared Unlock s2 failed: %v", err)
	}

	const nPerStore = 6
	var wg sync.WaitGroup
	errs := make(chan error, nPerStore*2)
	writeLoop := func(st *secrets.VaultStore, prefix string) {
		defer wg.Done()
		for i := 0; i < nPerStore; i++ {
			k := fmt.Sprintf("provider/%s/%d", prefix, i)
			if err := st.Set(ctx, k, []byte("val-"+k)); err != nil {
				errs <- err
			}
		}
	}
	wg.Add(2)
	go writeLoop(s1, "a")
	go writeLoop(s2, "b")
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Set error: %v", err)
	}

	verifier := secrets.NewVaultStore(sharedPath)
	if err := verifier.Unlock(ctx, pass); err != nil {
		t.Fatalf("verifier Unlock failed: %v", err)
	}
	for _, prefix := range []string{"a", "b"} {
		for i := 0; i < nPerStore; i++ {
			k := fmt.Sprintf("provider/%s/%d", prefix, i)
			got, err := verifier.Get(ctx, k)
			if err != nil || string(got) != "val-"+k {
				t.Fatalf("lost concurrent update for %s: got=%q err=%v", k, string(got), err)
			}
		}
	}
}
