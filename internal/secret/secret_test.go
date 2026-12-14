package secret

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/zalando/go-keyring"
)

func key32(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestFileStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.enc")
	s, err := NewFileStore(path, key32(7))
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	if s.Backend() != "file" {
		t.Errorf("backend = %s, want file", s.Backend())
	}

	val := []byte("super-secret-identity-key")
	if err := s.Set("identity", val); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := s.Get("identity")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(got, val) {
		t.Errorf("Get = %q, want %q", got, val)
	}

	// Persists across reopen with the same key.
	s2, err := NewFileStore(path, key32(7))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if got, err := s2.Get("identity"); err != nil || !bytes.Equal(got, val) {
		t.Errorf("after reopen Get = %q, %v", got, err)
	}

	if _, err := s2.Get("missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing key err = %v, want ErrNotFound", err)
	}
	if err := s2.Delete("identity"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s2.Get("identity"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete err = %v, want ErrNotFound", err)
	}
}

func TestFileStoreWrongKeyFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.enc")
	s, err := NewFileStore(path, key32(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("x", []byte("v")); err != nil {
		t.Fatal(err)
	}
	s2, err := NewFileStore(path, key32(2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Get("x"); err == nil {
		t.Error("expected decryption failure with wrong key, got nil")
	}
}

func TestOpenPrefersKeyring(t *testing.T) {
	keyring.MockInit() // in-memory keyring so the probe succeeds
	s, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if s.Backend() != "keyring" {
		t.Errorf("backend = %s, want keyring", s.Backend())
	}
	if err := s.Set("k", []byte("v")); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := s.Get("k")
	if err != nil || string(got) != "v" {
		t.Errorf("Get = %q, %v", got, err)
	}
	if _, err := s.Get("nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing key err = %v, want ErrNotFound", err)
	}
}
