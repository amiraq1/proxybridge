package secrets_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"proxybridge/internal/secrets"
)

func FuzzVaultDecrypt(f *testing.F) {
	// Build a minimal valid vault seed (using minimum valid 8192 KiB Argon2id cost so fuzz iterations stay fast)
	// alongside malformed/corrupted/hostile vault headers.
	pass := []byte("fuzz-passphrase")
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey(pass, salt, 1, 8192, 1, chacha20poly1305.KeySize)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		f.Fatalf("NewX: %v", err)
	}
	nonce := []byte("0123456789abcdefghijklmn")
	checkCT := aead.Seal(nil, nonce, []byte("proxybridge-vault-keycheck-v1"), []byte("proxybridge-vault-v1:__keycheck__"))
	badEntryCT := aead.Seal(nil, nonce, []byte("secret-value"), []byte("proxybridge-vault-v1:wrong-aad"))

	now := time.Now().UTC().Format(time.RFC3339Nano)
	validDoc := map[string]any{
		"version": 1,
		"kdf": map[string]any{
			"algorithm":  "argon2id",
			"salt_b64":   base64.StdEncoding.EncodeToString(salt),
			"time":       1,
			"memory_kib": 8192,
			"threads":    1,
			"key_len":    32,
		},
		"key_check": map[string]any{
			"nonce_b64":      base64.StdEncoding.EncodeToString(nonce),
			"ciphertext_b64": base64.StdEncoding.EncodeToString(checkCT),
			"created_at":     now,
			"updated_at":     now,
		},
		"entries": map[string]any{
			"provider/p1/auth": map[string]any{
				"nonce_b64":      base64.StdEncoding.EncodeToString(nonce),
				"ciphertext_b64": base64.StdEncoding.EncodeToString(badEntryCT),
				"created_at":     now,
				"updated_at":     now,
			},
		},
	}
	validSeedBytes, _ := json.Marshal(validDoc)

	seeds := [][]byte{
		{},
		[]byte("not-json"),
		[]byte("{}"),
		[]byte(`{"version":2}`),
		[]byte(`{"version":1,"kdf":{"algorithm":"argon2id","salt_b64":"AAAA","time":999999,"memory_kib":4294967295,"threads":255,"key_len":32}}`),
		validSeedBytes,
		validSeedBytes[:len(validSeedBytes)/2],
	}
	for _, s := range seeds {
		f.Add(s, pass)
	}

	dir := f.TempDir()
	vaultPath := filepath.Join(dir, "fuzz.enc")
	ctx := context.Background()

	f.Fuzz(func(t *testing.T, blob []byte, fuzzPass []byte) {
		if len(fuzzPass) > 1024 {
			fuzzPass = fuzzPass[:1024]
		}
		if err := os.WriteFile(vaultPath, blob, 0o600); err != nil {
			t.Fatalf("write fuzz vault: %v", err)
		}

		store := secrets.NewVaultStore(vaultPath)
		_, _ = store.IsInitialized(ctx)
		err := store.Unlock(ctx, fuzzPass)
		if err == nil {
			// If fuzzer hit a valid KeyCheck header, exercise Get/ListKeys across entries without panicking.
			keys, listErr := store.ListKeys(ctx, "")
			if listErr == nil {
				for _, k := range keys {
					_, _ = store.Get(ctx, k.Key)
				}
			}
			_ = store.Lock()
		}
	})
}
