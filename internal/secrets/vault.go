package secrets

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

type BackendType string

const (
	BackendLocalVault      BackendType = "local_vault"      // Default: Argon2id + XChaCha20-Poly1305
	BackendOSKeychain      BackendType = "os_keychain"      // Future desktop adapter
	BackendAndroidKeystore BackendType = "android_keystore" // Future Android adapter
)

const (
	vaultFormatVersion = 1
	vaultAADPrefix     = "proxybridge-vault-v1:"
	keyCheckEntryName  = "__keycheck__"
	keyCheckPlaintext  = "proxybridge-vault-keycheck-v1"

	defaultArgonTime    uint32 = 3
	defaultArgonMemory  uint32 = 65536 // 64 MiB
	defaultArgonThreads uint8  = 1
	defaultSaltLen             = 16
	maxSaltLen                 = 128
	maxArgonTime        uint32 = 16
	maxArgonMemoryKiB   uint32 = 262144 // 256 MiB cap to prevent OOM/LMK on corrupted headers
	maxArgonThreads     uint8  = 16
	maxVaultFileBytes   int64  = 16 << 20                 // 16 MiB
	masterKeyLen               = chacha20poly1305.KeySize // 32 bytes
)

var (
	ErrVaultNotInitialized     = errors.New("secrets: vault not initialized")
	ErrVaultAlreadyInitialized = errors.New("secrets: vault already initialized")
	ErrVaultLocked             = errors.New("secrets: vault is locked")
	ErrInvalidPassphrase       = errors.New("secrets: invalid passphrase")
	ErrSecretNotFound          = errors.New("secrets: secret not found")
	ErrInvalidKey              = errors.New("secrets: invalid secret key")
	ErrVaultCorrupted          = errors.New("secrets: vault format corrupted")
)

type SecretMeta struct {
	Key       string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// SecretStore isolates encrypted credential persistence from core domain logic.
type SecretStore interface {
	Backend() BackendType
	IsInitialized(ctx context.Context) (bool, error)
	IsUnlocked() bool

	Init(ctx context.Context, passphrase []byte) error
	Unlock(ctx context.Context, passphrase []byte) error
	Lock() error

	Set(ctx context.Context, key string, plaintext []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
	Delete(ctx context.Context, key string) error
	ListKeys(ctx context.Context, prefix string) ([]SecretMeta, error)
	RotateMasterKey(ctx context.Context, oldPassphrase, newPassphrase []byte) error
}

// KDFParams defines Argon2id derivation parameters stored in the vault header.
type KDFParams struct {
	Algorithm string `json:"algorithm"`
	SaltB64   string `json:"salt_b64"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
	KeyLen    uint32 `json:"key_len"`
}

type encryptedRecord struct {
	NonceB64      string    `json:"nonce_b64"`
	CiphertextB64 string    `json:"ciphertext_b64"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type vaultDocument struct {
	Version  int                        `json:"version"`
	KDF      KDFParams                  `json:"kdf"`
	KeyCheck encryptedRecord            `json:"key_check"`
	Entries  map[string]encryptedRecord `json:"entries"`
}

// VaultStore implements SecretStore backed by an encrypted 0600 file using
// Argon2id key derivation and XChaCha20-Poly1305 authenticated encryption.
type VaultStore struct {
	mu        sync.RWMutex
	path      string
	unlocked  bool
	masterKey []byte
	doc       *vaultDocument
	lastMod   time.Time
	lastSize  int64
}

// NewVaultStore constructs a local encrypted VaultStore at the given path.
func NewVaultStore(path string) *VaultStore {
	return &VaultStore{
		path: path,
	}
}

// ZeroBytes overwrites b with zero bytes.
// Note: Due to Go garbage collection and stack copying, zeroization reduces
// heap retention duration on a best-effort basis rather than providing a hard guarantee.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (v *VaultStore) Backend() BackendType {
	return BackendLocalVault
}

func (v *VaultStore) IsInitialized(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	v.mu.RLock()
	defer v.mu.RUnlock()

	info, err := os.Stat(v.path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("secrets: stat vault: %w", err)
	}
	return !info.IsDir() && info.Size() > 0, nil
}

func (v *VaultStore) IsUnlocked() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.unlocked && len(v.masterKey) == masterKeyLen
}

func (v *VaultStore) Init(ctx context.Context, passphrase []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(passphrase) == 0 {
		return ErrInvalidPassphrase
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	unlockFile, err := lockVaultSidecar(v.path, true)
	if err != nil {
		return err
	}
	defer unlockFile()

	if info, err := os.Stat(v.path); err == nil {
		if info.IsDir() {
			return ErrVaultCorrupted
		}
		if info.Size() > 0 {
			return ErrVaultAlreadyInitialized
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("secrets: stat vault: %w", err)
	}

	salt := make([]byte, defaultSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return fmt.Errorf("secrets: generate salt: %w", err)
	}

	kdf := KDFParams{
		Algorithm: "argon2id",
		SaltB64:   base64.StdEncoding.EncodeToString(salt),
		Time:      defaultArgonTime,
		MemoryKiB: defaultArgonMemory,
		Threads:   defaultArgonThreads,
		KeyLen:    masterKeyLen,
	}
	key := deriveKey(passphrase, salt, kdf)

	now := time.Now().UTC()
	checkRec, err := sealRecord(key, keyCheckEntryName, []byte(keyCheckPlaintext), now, now)
	if err != nil {
		ZeroBytes(key)
		return err
	}

	doc := &vaultDocument{
		Version:  vaultFormatVersion,
		KDF:      kdf,
		KeyCheck: checkRec,
		Entries:  make(map[string]encryptedRecord),
	}
	if err := writeVaultFileAtomic(v.path, doc); err != nil {
		ZeroBytes(key)
		return err
	}

	ZeroBytes(v.masterKey)
	v.masterKey = key
	v.doc = doc
	v.unlocked = true
	v.updateStatLocked()
	return nil
}

func (v *VaultStore) Unlock(ctx context.Context, passphrase []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(passphrase) == 0 {
		return ErrInvalidPassphrase
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	unlockFile, err := lockVaultSidecar(v.path, false)
	if err != nil {
		return err
	}
	defer unlockFile()

	doc, info, err := readVaultFileWithInfo(v.path)
	if err != nil {
		return err
	}

	salt, err := base64.StdEncoding.DecodeString(doc.KDF.SaltB64)
	if err != nil || len(salt) < defaultSaltLen || len(salt) > maxSaltLen {
		return ErrVaultCorrupted
	}

	key := deriveKey(passphrase, salt, doc.KDF)
	plainCheck, err := openRecord(key, keyCheckEntryName, doc.KeyCheck)
	if err != nil {
		ZeroBytes(key)
		return ErrInvalidPassphrase
	}
	defer ZeroBytes(plainCheck)

	if string(plainCheck) != keyCheckPlaintext {
		ZeroBytes(key)
		return ErrInvalidPassphrase
	}

	ZeroBytes(v.masterKey)
	v.masterKey = key
	v.doc = doc
	v.unlocked = true
	v.lastMod = info.ModTime()
	v.lastSize = info.Size()
	return nil
}

func (v *VaultStore) Lock() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.clearUnlockedStateLocked()
	return nil
}

func (v *VaultStore) Set(ctx context.Context, key string, plaintext []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateSecretKey(key); err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.unlocked || len(v.masterKey) != masterKeyLen || v.doc == nil {
		return ErrVaultLocked
	}

	unlockFile, err := lockVaultSidecar(v.path, true)
	if err != nil {
		return err
	}
	defer unlockFile()

	docDisk, _, err := readVaultFileWithInfo(v.path)
	if err != nil {
		return err
	}
	if err := v.verifyMasterKeyLocked(docDisk); err != nil {
		return err
	}

	now := time.Now().UTC()
	createdAt := now
	if existing, ok := docDisk.Entries[key]; ok && !existing.CreatedAt.IsZero() {
		createdAt = existing.CreatedAt
	}

	rec, err := sealRecord(v.masterKey, key, plaintext, createdAt, now)
	if err != nil {
		return err
	}

	docCopy := cloneVaultDoc(docDisk)
	docCopy.Entries[key] = rec
	if err := writeVaultFileAtomic(v.path, docCopy); err != nil {
		return err
	}
	v.doc = docCopy
	v.updateStatLocked()
	return nil
}

func (v *VaultStore) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateSecretKey(key); err != nil {
		return nil, err
	}

	v.mu.RLock()
	if !v.unlocked || len(v.masterKey) != masterKeyLen || v.doc == nil {
		v.mu.RUnlock()
		return nil, ErrVaultLocked
	}
	if !v.needsDiskReloadLocked() {
		rec, ok := v.doc.Entries[key]
		if !ok {
			v.mu.RUnlock()
			return nil, ErrSecretNotFound
		}
		plain, err := openRecord(v.masterKey, key, rec)
		v.mu.RUnlock()
		if err != nil {
			return nil, ErrVaultCorrupted
		}
		return plain, nil
	}
	v.mu.RUnlock()

	// Refresh snapshot safely under write mutex if another process updated vault.enc.
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.unlocked || len(v.masterKey) != masterKeyLen || v.doc == nil {
		return nil, ErrVaultLocked
	}
	if v.needsDiskReloadLocked() {
		if err := v.reloadFromDiskLocked(); err != nil {
			return nil, err
		}
	}
	rec, ok := v.doc.Entries[key]
	if !ok {
		return nil, ErrSecretNotFound
	}
	plain, err := openRecord(v.masterKey, key, rec)
	if err != nil {
		return nil, ErrVaultCorrupted
	}
	return plain, nil
}

func (v *VaultStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateSecretKey(key); err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.unlocked || len(v.masterKey) != masterKeyLen || v.doc == nil {
		return ErrVaultLocked
	}

	unlockFile, err := lockVaultSidecar(v.path, true)
	if err != nil {
		return err
	}
	defer unlockFile()

	docDisk, _, err := readVaultFileWithInfo(v.path)
	if err != nil {
		return err
	}
	if err := v.verifyMasterKeyLocked(docDisk); err != nil {
		return err
	}

	if _, ok := docDisk.Entries[key]; !ok {
		v.doc = docDisk
		v.updateStatLocked()
		return ErrSecretNotFound
	}

	docCopy := cloneVaultDoc(docDisk)
	delete(docCopy.Entries, key)
	if err := writeVaultFileAtomic(v.path, docCopy); err != nil {
		return err
	}
	v.doc = docCopy
	v.updateStatLocked()
	return nil
}

func (v *VaultStore) ListKeys(ctx context.Context, prefix string) ([]SecretMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.unlocked || len(v.masterKey) != masterKeyLen || v.doc == nil {
		return nil, ErrVaultLocked
	}
	if v.needsDiskReloadLocked() {
		if err := v.reloadFromDiskLocked(); err != nil {
			return nil, err
		}
	}

	out := make([]SecretMeta, 0, len(v.doc.Entries))
	for k, rec := range v.doc.Entries {
		if prefix != "" && !strings.HasPrefix(k, prefix) {
			continue
		}
		out = append(out, SecretMeta{
			Key:       k,
			CreatedAt: rec.CreatedAt,
			UpdatedAt: rec.UpdatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Key < out[j].Key
	})
	return out, nil
}

func (v *VaultStore) RotateMasterKey(ctx context.Context, oldPassphrase, newPassphrase []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(oldPassphrase) == 0 || len(newPassphrase) == 0 {
		return ErrInvalidPassphrase
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	unlockFile, err := lockVaultSidecar(v.path, true)
	if err != nil {
		return err
	}
	defer unlockFile()

	doc, _, err := readVaultFileWithInfo(v.path)
	if err != nil {
		return err
	}
	oldSalt, err := base64.StdEncoding.DecodeString(doc.KDF.SaltB64)
	if err != nil || len(oldSalt) < defaultSaltLen || len(oldSalt) > maxSaltLen {
		return ErrVaultCorrupted
	}

	oldKey := deriveKey(oldPassphrase, oldSalt, doc.KDF)
	defer ZeroBytes(oldKey)

	checkPlain, err := openRecord(oldKey, keyCheckEntryName, doc.KeyCheck)
	if err != nil {
		return ErrInvalidPassphrase
	}
	defer ZeroBytes(checkPlain)
	if string(checkPlain) != keyCheckPlaintext {
		return ErrInvalidPassphrase
	}

	newSalt := make([]byte, defaultSaltLen)
	if _, err := io.ReadFull(rand.Reader, newSalt); err != nil {
		return fmt.Errorf("secrets: generate salt: %w", err)
	}
	newKDF := KDFParams{
		Algorithm: "argon2id",
		SaltB64:   base64.StdEncoding.EncodeToString(newSalt),
		Time:      defaultArgonTime,
		MemoryKiB: defaultArgonMemory,
		Threads:   defaultArgonThreads,
		KeyLen:    masterKeyLen,
	}
	newKey := deriveKey(newPassphrase, newSalt, newKDF)

	now := time.Now().UTC()
	newCheck, err := sealRecord(newKey, keyCheckEntryName, []byte(keyCheckPlaintext), now, now)
	if err != nil {
		ZeroBytes(newKey)
		return err
	}

	newEntries := make(map[string]encryptedRecord, len(doc.Entries))
	for k, rec := range doc.Entries {
		plain, err := openRecord(oldKey, k, rec)
		if err != nil {
			ZeroBytes(newKey)
			return ErrVaultCorrupted
		}
		resealed, sealErr := sealRecord(newKey, k, plain, rec.CreatedAt, now)
		ZeroBytes(plain)
		if sealErr != nil {
			ZeroBytes(newKey)
			return sealErr
		}
		newEntries[k] = resealed
	}

	newDoc := &vaultDocument{
		Version:  vaultFormatVersion,
		KDF:      newKDF,
		KeyCheck: newCheck,
		Entries:  newEntries,
	}
	if err := writeVaultFileAtomic(v.path, newDoc); err != nil {
		ZeroBytes(newKey)
		return err
	}

	ZeroBytes(v.masterKey)
	v.masterKey = newKey
	v.doc = newDoc
	v.unlocked = true
	v.updateStatLocked()
	return nil
}

func (v *VaultStore) clearUnlockedStateLocked() {
	ZeroBytes(v.masterKey)
	v.masterKey = nil
	v.doc = nil
	v.unlocked = false
	v.lastMod = time.Time{}
	v.lastSize = 0
}

func (v *VaultStore) updateStatLocked() {
	if info, err := os.Stat(v.path); err == nil {
		v.lastMod = info.ModTime()
		v.lastSize = info.Size()
	}
}

func (v *VaultStore) needsDiskReloadLocked() bool {
	info, err := os.Stat(v.path)
	if err != nil {
		return true
	}
	return info.Size() != v.lastSize || !info.ModTime().Equal(v.lastMod)
}

func (v *VaultStore) reloadFromDiskLocked() error {
	unlockFile, err := lockVaultSidecar(v.path, false)
	if err != nil {
		return err
	}
	defer unlockFile()

	doc, info, err := readVaultFileWithInfo(v.path)
	if err != nil {
		if errors.Is(err, ErrVaultNotInitialized) {
			v.clearUnlockedStateLocked()
			return ErrVaultLocked
		}
		return err
	}
	if err := v.verifyMasterKeyLocked(doc); err != nil {
		return err
	}
	v.doc = doc
	v.lastMod = info.ModTime()
	v.lastSize = info.Size()
	return nil
}

func (v *VaultStore) verifyMasterKeyLocked(doc *vaultDocument) error {
	plainCheck, err := openRecord(v.masterKey, keyCheckEntryName, doc.KeyCheck)
	if err != nil {
		v.clearUnlockedStateLocked()
		return ErrVaultLocked
	}
	defer ZeroBytes(plainCheck)
	if string(plainCheck) != keyCheckPlaintext {
		v.clearUnlockedStateLocked()
		return ErrVaultLocked
	}
	return nil
}

func deriveKey(passphrase, salt []byte, p KDFParams) []byte {
	return argon2.IDKey(passphrase, salt, p.Time, p.MemoryKiB, p.Threads, p.KeyLen)
}

func sealRecord(key []byte, entryKey string, plaintext []byte, createdAt, updatedAt time.Time) (encryptedRecord, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return encryptedRecord{}, fmt.Errorf("secrets: init cipher: %w", err)
	}

	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return encryptedRecord{}, fmt.Errorf("secrets: generate nonce: %w", err)
	}

	aad := []byte(vaultAADPrefix + entryKey)
	ciphertext := aead.Seal(nil, nonce, plaintext, aad)
	return encryptedRecord{
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
		CreatedAt:     createdAt.UTC(),
		UpdatedAt:     updatedAt.UTC(),
	}, nil
}

func openRecord(key []byte, entryKey string, rec encryptedRecord) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("secrets: init cipher: %w", err)
	}

	nonce, err := base64.StdEncoding.DecodeString(rec.NonceB64)
	if err != nil || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, ErrVaultCorrupted
	}
	ciphertext, err := base64.StdEncoding.DecodeString(rec.CiphertextB64)
	if err != nil || len(ciphertext) < aead.Overhead() {
		return nil, ErrVaultCorrupted
	}

	aad := []byte(vaultAADPrefix + entryKey)
	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, err
	}
	return plain, nil
}

func validateSecretKey(key string) error {
	if key == "" || len(key) > 256 || key == keyCheckEntryName || strings.ContainsAny(key, "\r\n\x00") {
		return ErrInvalidKey
	}
	return nil
}

func readVaultFileWithInfo(path string) (*vaultDocument, os.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, ErrVaultNotInitialized
		}
		return nil, nil, fmt.Errorf("secrets: stat vault: %w", err)
	}
	if info.IsDir() || info.Size() <= 0 || info.Size() > maxVaultFileBytes {
		return nil, nil, ErrVaultCorrupted
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, ErrVaultNotInitialized
		}
		return nil, nil, fmt.Errorf("secrets: read vault: %w", err)
	}
	if int64(len(raw)) > maxVaultFileBytes {
		return nil, nil, ErrVaultCorrupted
	}

	var doc vaultDocument
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, ErrVaultCorrupted
	}
	if dec.More() {
		return nil, nil, ErrVaultCorrupted
	}
	if doc.Version != vaultFormatVersion ||
		doc.KDF.Algorithm != "argon2id" ||
		doc.KDF.Time < 1 || doc.KDF.Time > maxArgonTime ||
		doc.KDF.MemoryKiB < 8192 || doc.KDF.MemoryKiB > maxArgonMemoryKiB ||
		doc.KDF.Threads < 1 || doc.KDF.Threads > maxArgonThreads ||
		doc.KDF.KeyLen != masterKeyLen {
		return nil, nil, ErrVaultCorrupted
	}
	salt, err := base64.StdEncoding.DecodeString(doc.KDF.SaltB64)
	if err != nil || len(salt) < defaultSaltLen || len(salt) > maxSaltLen {
		return nil, nil, ErrVaultCorrupted
	}
	if doc.Entries == nil {
		doc.Entries = make(map[string]encryptedRecord)
	}
	for k := range doc.Entries {
		if err := validateSecretKey(k); err != nil {
			return nil, nil, ErrVaultCorrupted
		}
	}
	return &doc, info, nil
}

func writeVaultFileAtomic(path string, doc *vaultDocument) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("secrets: create vault directory: %w", err)
	}

	payload, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("secrets: encode vault: %w", err)
	}
	defer ZeroBytes(payload)
	payload = append(payload, '\n')

	tmpFile, err := os.CreateTemp(dir, ".vault-*.tmp")
	if err != nil {
		return fmt.Errorf("secrets: create temp vault file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("secrets: chmod temp vault file: %w", err)
	}
	if _, err := tmpFile.Write(payload); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("secrets: write temp vault file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("secrets: sync temp vault file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("secrets: close temp vault file: %w", err)
	}
	if err := renameVaultFile(tmpPath, path); err != nil {
		return fmt.Errorf("secrets: rename vault file: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("secrets: chmod vault file: %w", err)
	}
	syncDir(dir)
	cleanup = false
	return nil
}

func cloneVaultDoc(src *vaultDocument) *vaultDocument {
	entries := make(map[string]encryptedRecord, len(src.Entries))
	for k, v := range src.Entries {
		entries[k] = v
	}
	return &vaultDocument{
		Version:  src.Version,
		KDF:      src.KDF,
		KeyCheck: src.KeyCheck,
		Entries:  entries,
	}
}
