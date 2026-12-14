package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/caplagroup/interconnect/internal/atomicfile"
)

var (
	// ErrNotSetUp is returned when attempting to log in before SetUp.
	ErrNotSetUp = errors.New("no login configured")
	// ErrAlreadySetUp is returned by SetUp when a login already exists.
	ErrAlreadySetUp = errors.New("login already configured")
	// ErrInvalidPassword is returned for a wrong password.
	ErrInvalidPassword = errors.New("invalid password")
)

// ErrLockedOut indicates attempts are temporarily blocked by the backoff.
type ErrLockedOut struct{ RetryAfter time.Duration }

func (e *ErrLockedOut) Error() string {
	return fmt.Sprintf("too many attempts; retry in %s", e.RetryAfter.Round(time.Second))
}

const loginFile = "login.json"

type loginState struct {
	Email       string    `json:"email"`
	Verifier    *Verifier `json:"verifier"`
	Failures    int       `json:"failures"`
	LockedUntil time.Time `json:"locked_until"`
}

// Login manages a device's local email+password unlock. The verifier is a
// one-way hash stored in login.json (shadow-style); the lockout state is
// persisted alongside so a restart cannot reset an in-progress backoff.
type Login struct {
	dir      string
	email    string
	verifier *Verifier
	lockout  *Lockout
}

// OpenLogin loads the login state from dir, or returns an un-configured Login
// (IsSetUp() == false) if none exists yet.
func OpenLogin(dir string) (*Login, error) {
	l := &Login{dir: dir, lockout: NewLockout(DefaultLockoutConfig)}
	b, err := os.ReadFile(filepath.Join(dir, loginFile))
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read login.json: %w", err)
	}
	var st loginState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("parse login.json: %w", err)
	}
	l.email = st.Email
	l.verifier = st.Verifier
	l.lockout = Restore(DefaultLockoutConfig, st.Failures, st.LockedUntil)
	return l, nil
}

// IsSetUp reports whether a login has been configured.
func (l *Login) IsSetUp() bool { return l.verifier != nil }

// Email returns the configured (normalized) email.
func (l *Login) Email() string { return l.email }

// SetUp configures the login with the default Argon2id parameters.
func (l *Login) SetUp(email, password string) error {
	return l.SetUpWithParams(email, password, DefaultArgon2Params)
}

// SetUpWithParams configures the login, validating the password policy first.
// Exposed mainly so tests can use cheap Argon2 parameters.
func (l *Login) SetUpWithParams(email, password string, p Argon2Params) error {
	if l.IsSetUp() {
		return ErrAlreadySetUp
	}
	password = NormalizePassword(password)
	if err := ValidatePassword(password); err != nil {
		return err
	}
	v, err := NewVerifierWithParams(password, p)
	if err != nil {
		return err
	}
	l.email = NormalizeEmail(email)
	l.verifier = v
	return l.persist()
}

// Attempt verifies password, applying the lockout. It returns nil on success,
// *ErrLockedOut while locked, or ErrInvalidPassword on a wrong password.
func (l *Login) Attempt(password string) error {
	if !l.IsSetUp() {
		return ErrNotSetUp
	}
	if ok, retry := l.lockout.Allowed(); !ok {
		return &ErrLockedOut{RetryAfter: retry}
	}
	if !l.verifier.Verify(NormalizePassword(password)) {
		l.lockout.Fail()
		_ = l.persist()
		return ErrInvalidPassword
	}
	l.lockout.Success()
	_ = l.persist()
	return nil
}

func (l *Login) persist() error {
	failures, until := l.lockout.Snapshot()
	st := loginState{Email: l.email, Verifier: l.verifier, Failures: failures, LockedUntil: until}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(filepath.Join(l.dir, loginFile), b, 0o600)
}
