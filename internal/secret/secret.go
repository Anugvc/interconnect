// Package secret stores small device secrets (notably the identity private key)
// at rest. It prefers the OS keyring (GNOME Keyring / KWallet / Windows
// Credential Manager) and falls back to an AES-256-GCM encrypted file keyed by a
// password-derived key for headless/minimal Linux hosts that lack a keyring.
//
// The login verifier is NOT stored here — it is a one-way Argon2id hash kept in
// a shadow-style file (see internal/auth), which avoids a chicken-and-egg with
// the password-derived file key used by the fallback backend.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/caplagroup/interconnect/internal/atomicfile"
	"github.com/zalando/go-keyring"
)

// ErrNotFound is returned by Get/Delete when the key is absent.
var ErrNotFound = errors.New("secret not found")

// Store persists named secret values.
type Store interface {
	Set(key string, value []byte) error
	Get(key string) ([]byte, error)
	Delete(key string) error
	Backend() string
}

const keyringService = "interconnect"

// Open returns the best available store. It prefers the OS keyring; if that is
// unavailable it uses an encrypted file under dir, keyed by fileKey (32 bytes,
// derived by the caller from the password via Argon2id). fileKey is ignored
// when the keyring is used; it is required (32 bytes) for the fallback.
func Open(dir string, fileKey []byte) (Store, error) {
	if keyringAvailable() {
		return keyringStore{}, nil
	}
	if len(fileKey) != 32 {
		return nil, fmt.Errorf("keyring unavailable and fileKey is %d bytes, want 32", len(fileKey))
	}
	return NewFileStore(filepath.Join(dir, "secrets.enc"), fileKey)
}

func keyringAvailable() bool {
	const probe = "__interconnect_probe__"
	if err := keyring.Set(keyringService, probe, "1"); err != nil {
		return false
	}
	// defer so an interruption between Set and Delete still cleans up the probe.
	defer func() { _ = keyring.Delete(keyringService, probe) }()
	return true
}

// ---- keyring backend ----

type keyringStore struct{}

func (keyringStore) Backend() string { return "keyring" }

func (keyringStore) Set(key string, value []byte) error {
	return keyring.Set(keyringService, key, base64.StdEncoding.EncodeToString(value))
}

func (keyringStore) Get(key string) ([]byte, error) {
	s, err := keyring.Get(keyringService, key)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(s)
}

func (keyringStore) Delete(key string) error {
	err := keyring.Delete(keyringService, key)
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// ---- encrypted-file backend ----

type fileStore struct {
	path string
	aead cipher.AEAD
	mu   sync.Mutex
	data map[string]string // key -> base64(nonce || ciphertext)
}

// NewFileStore opens (or creates) an AES-256-GCM encrypted store at path. key
// must be 32 bytes. Values are encrypted individually with the key name as
// additional authenticated data; the key names themselves are not secret.
func NewFileStore(path string, key []byte) (Store, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("file store key is %d bytes, want 32", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	fs := &fileStore{path: path, aead: aead, data: map[string]string{}}
	if err := fs.load(); err != nil {
		return nil, err
	}
	return fs, nil
}

func (fs *fileStore) Backend() string { return "file" }

func (fs *fileStore) load() error {
	b, err := os.ReadFile(fs.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, &fs.data)
}

func (fs *fileStore) save() error {
	b, err := json.Marshal(fs.data)
	if err != nil {
		return err
	}
	// Atomic: a crash mid-write must not truncate the file holding the
	// irreplaceable device identity key.
	return atomicfile.WriteFile(fs.path, b, 0o600)
}

func (fs *fileStore) Set(key string, value []byte) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	nonce := make([]byte, fs.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := fs.aead.Seal(nonce, nonce, value, []byte(key))
	fs.data[key] = base64.StdEncoding.EncodeToString(ct)
	return fs.save()
}

func (fs *fileStore) Get(key string) ([]byte, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	s, ok := fs.data[key]
	if !ok {
		return nil, ErrNotFound
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	ns := fs.aead.NonceSize()
	if len(raw) < ns {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ct := raw[:ns], raw[ns:]
	out, err := fs.aead.Open(nil, nonce, ct, []byte(key))
	if err != nil {
		return nil, fmt.Errorf("decrypt secret (wrong password or corrupt store): %w", err)
	}
	return out, nil
}

func (fs *fileStore) Delete(key string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if _, ok := fs.data[key]; !ok {
		return ErrNotFound
	}
	delete(fs.data, key)
	return fs.save()
}
