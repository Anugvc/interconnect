package auth

import (
	"errors"
	"testing"
	"time"
)

// cheapParams keep Argon2 fast in tests.
var cheapParams = Argon2Params{Time: 1, Memory: 16, Threads: 1, KeyLen: 16}

func TestValidatePassword(t *testing.T) {
	cases := []struct {
		pw      string
		wantErr error
	}{
		{"abc", ErrPasswordTooShort},
		{"12345", ErrPasswordTooShort},
		{"password", ErrPasswordCommon},
		{"QWERTY123", ErrPasswordCommon}, // case-insensitive
		{"aaaaaa", ErrPasswordTrivial},
		{"mnopqr", ErrPasswordTrivial}, // ascending, not in blocklist
		{"fedcba", ErrPasswordTrivial}, // descending, not in blocklist
		{"abcabc", nil},
		{"corgi-castle-42", nil},
		{"Tr0ub4dor&3xyz", nil},
	}
	for _, c := range cases {
		err := ValidatePassword(c.pw)
		if !errors.Is(err, c.wantErr) {
			t.Errorf("ValidatePassword(%q) = %v, want %v", c.pw, err, c.wantErr)
		}
	}
}

func TestMeetsKVMRecommendation(t *testing.T) {
	if MeetsKVMRecommendation("short1!") {
		t.Error("7-char password should not meet KVM recommendation")
	}
	if !MeetsKVMRecommendation("correct-horse-battery") {
		t.Error("long valid passphrase should meet KVM recommendation")
	}
	if MeetsKVMRecommendation("administrator") { // 13 chars but in the blocklist
		t.Error("a blocklisted 12+ char password should not meet KVM recommendation")
	}
}

func TestVerifier(t *testing.T) {
	v, err := NewVerifierWithParams("corgi-castle-42", cheapParams)
	if err != nil {
		t.Fatalf("NewVerifierWithParams: %v", err)
	}
	if !v.Verify("corgi-castle-42") {
		t.Error("correct password did not verify")
	}
	if v.Verify("corgi-castle-43") {
		t.Error("wrong password verified")
	}
	if len(v.Salt) != 16 {
		t.Errorf("salt length = %d, want 16", len(v.Salt))
	}
}

func TestLockoutBackoff(t *testing.T) {
	cfg := LockoutConfig{FreeTries: 2, Base: time.Second, Max: 8 * time.Second}
	l := NewLockout(cfg)
	cur := time.Unix(1_000_000, 0)
	l.now = func() time.Time { return cur }

	if ok, _ := l.Allowed(); !ok {
		t.Fatal("fresh lockout should allow")
	}
	l.Fail() // 1
	l.Fail() // 2 (within free tries)
	if ok, _ := l.Allowed(); !ok {
		t.Fatal("should still allow within free tries")
	}
	l.Fail() // 3 -> lock for Base (1s)
	ok, retry := l.Allowed()
	if ok {
		t.Fatal("should be locked after exceeding free tries")
	}
	if retry <= 0 || retry > time.Second {
		t.Errorf("retry = %v, want (0, 1s]", retry)
	}

	cur = cur.Add(time.Second) // wait out
	if ok, _ := l.Allowed(); !ok {
		t.Fatal("should allow after lock expires")
	}
	l.Fail() // 4 -> lock for 2s
	_, retry = l.Allowed()
	if retry <= time.Second || retry > 2*time.Second {
		t.Errorf("retry = %v, want (1s, 2s]", retry)
	}

	l.Success()
	if ok, _ := l.Allowed(); !ok {
		t.Fatal("success should clear lock")
	}
	if f, _ := l.Snapshot(); f != 0 {
		t.Errorf("failures after success = %d, want 0", f)
	}
}

func TestLockoutMaxCap(t *testing.T) {
	cfg := LockoutConfig{FreeTries: 0, Base: time.Second, Max: 4 * time.Second}
	l := NewLockout(cfg)
	cur := time.Unix(0, 0)
	l.now = func() time.Time { return cur }
	for i := 0; i < 20; i++ {
		l.Fail()
	}
	_, retry := l.Allowed()
	if retry > 4*time.Second {
		t.Errorf("retry = %v exceeds Max cap 4s", retry)
	}
}

func TestLoginFlow(t *testing.T) {
	dir := t.TempDir()
	l, err := OpenLogin(dir)
	if err != nil {
		t.Fatalf("OpenLogin: %v", err)
	}
	if l.IsSetUp() {
		t.Fatal("fresh dir should not be set up")
	}

	// Policy is enforced at setup.
	if err := l.SetUpWithParams("a@b.com", "123456", cheapParams); !errors.Is(err, ErrPasswordCommon) {
		t.Errorf("weak setup err = %v, want ErrPasswordCommon", err)
	}

	if err := l.SetUpWithParams("  Admin@Caplagroup.COM ", "corgi-castle-42", cheapParams); err != nil {
		t.Fatalf("SetUp: %v", err)
	}
	if l.Email() != "admin@caplagroup.com" {
		t.Errorf("email = %q, want normalized admin@caplagroup.com", l.Email())
	}
	if err := l.SetUpWithParams("x@y.com", "another-good-1", cheapParams); !errors.Is(err, ErrAlreadySetUp) {
		t.Errorf("second SetUp err = %v, want ErrAlreadySetUp", err)
	}

	// Persisted: reopen and verify.
	l2, err := OpenLogin(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if !l2.IsSetUp() || l2.Email() != "admin@caplagroup.com" {
		t.Fatalf("reopened login not restored: setup=%v email=%q", l2.IsSetUp(), l2.Email())
	}
	if err := l2.Attempt("corgi-castle-42"); err != nil {
		t.Errorf("correct password Attempt = %v, want nil", err)
	}

	// Lockout after repeated wrong attempts (DefaultLockoutConfig: FreeTries=3).
	for i := 0; i < 4; i++ {
		if err := l2.Attempt("wrong-password"); !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("wrong attempt %d err = %v, want ErrInvalidPassword", i, err)
		}
	}
	var locked *ErrLockedOut
	if err := l2.Attempt("wrong-password"); !errors.As(err, &locked) {
		t.Errorf("after 4 failures, attempt err = %v, want *ErrLockedOut", err)
	}
}
