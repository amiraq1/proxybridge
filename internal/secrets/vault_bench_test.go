package secrets_test

import (
	"context"
	"path/filepath"
	"testing"

	"proxybridge/internal/secrets"
)

func BenchmarkVaultInit(b *testing.B) {
	ctx := context.Background()
	pass := []byte("bench-passphrase-12345")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		path := filepath.Join(b.TempDir(), "vault.enc")
		v := secrets.NewVaultStore(path)
		if err := v.Init(ctx, pass); err != nil {
			b.Fatalf("Init: %v", err)
		}
	}
}

func BenchmarkVaultUnlock(b *testing.B) {
	ctx := context.Background()
	pass := []byte("bench-passphrase-12345")
	path := filepath.Join(b.TempDir(), "vault.enc")
	v := secrets.NewVaultStore(path)
	if err := v.Init(ctx, pass); err != nil {
		b.Fatalf("Init: %v", err)
	}
	if err := v.Set(ctx, "provider/p1/auth", []byte("urn_bench_secret_token")); err != nil {
		b.Fatalf("Set: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		v2 := secrets.NewVaultStore(path)
		if err := v2.Unlock(ctx, pass); err != nil {
			b.Fatalf("Unlock: %v", err)
		}
	}
}

func BenchmarkVaultSetAndGet(b *testing.B) {
	ctx := context.Background()
	pass := []byte("bench-passphrase-12345")
	path := filepath.Join(b.TempDir(), "vault.enc")
	v := secrets.NewVaultStore(path)
	if err := v.Init(ctx, pass); err != nil {
		b.Fatalf("Init: %v", err)
	}
	secret := []byte(`{"track":"hosted_proxy","protocol":"https","host":"198.51.100.1","port":443,"username":"u","password":"p"}`)
	if err := v.Set(ctx, "proxy/px_0/cred", secret); err != nil {
		b.Fatalf("Set: %v", err)
	}

	b.Run("Get", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			got, err := v.Get(ctx, "proxy/px_0/cred")
			if err != nil {
				b.Fatalf("Get: %v", err)
			}
			secrets.ZeroBytes(got)
		}
	})

	b.Run("Set", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := v.Set(ctx, "proxy/px_0/cred", secret); err != nil {
				b.Fatalf("Set: %v", err)
			}
		}
	})
}
