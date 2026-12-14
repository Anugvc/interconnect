package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"

	"golang.org/x/crypto/argon2"
)

// Argon2Params are the Argon2id cost parameters for the local-login verifier.
type Argon2Params struct {
	Time    uint32 `json:"t"`
	Memory  uint32 `json:"m"` // in KiB
	Threads uint8  `json:"p"`
	KeyLen  uint32 `json:"len"`
}

// DefaultArgon2Params follow OWASP 2025 guidance for an interactive login that
// runs once at unlock: 64 MiB, 3 iterations, 1 lane.
var DefaultArgon2Params = Argon2Params{Time: 3, Memory: 64 * 1024, Threads: 1, KeyLen: 32}

// Verifier is a stored Argon2id hash of the login password. It is a one-way
// hash (shadow-style), not an encryption key, so it is safe to persist as-is.
type Verifier struct {
	Params Argon2Params `json:"params"`
	Salt   []byte       `json:"salt"`
	Hash   []byte       `json:"hash"`
}

// NewVerifier hashes password with the default parameters and a fresh random
// salt.
func NewVerifier(password string) (*Verifier, error) {
	return NewVerifierWithParams(password, DefaultArgon2Params)
}

// NewVerifierWithParams hashes password with the given parameters. Exposed
// mainly so tests can use cheap parameters.
func NewVerifierWithParams(password string, p Argon2Params) (*Verifier, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	return &Verifier{Params: p, Salt: salt, Hash: hash}, nil
}

// Verify reports whether password matches the stored hash, in constant time.
func (v *Verifier) Verify(password string) bool {
	h := argon2.IDKey([]byte(password), v.Salt, v.Params.Time, v.Params.Memory, v.Params.Threads, v.Params.KeyLen)
	return subtle.ConstantTimeCompare(h, v.Hash) == 1
}
