package auth

import (
	"bufio"
	_ "embed"
	"errors"
	"fmt"
	"strings"
)

// MinPasswordLength is the enforced floor. The user chose 6; longer is allowed
// and encouraged. KVM-capable groups are nudged toward KVMRecommendedLength.
const (
	MinPasswordLength    = 6
	KVMRecommendedLength = 12
)

var (
	ErrPasswordTooShort = fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	ErrPasswordCommon   = errors.New("password is too common or appears in breach lists; choose another")
	ErrPasswordTrivial  = errors.New("password is too predictable (repeated or sequential characters)")
)

// common_passwords.txt is a starter blocklist of the most common / breached
// passwords. TODO(before GA): expand to a full top-N list (e.g. SecLists /
// HIBP top 100k) embedded or loaded from disk.
//
//go:embed common_passwords.txt
var commonPasswordsRaw string

var commonPasswords = loadCommon()

func loadCommon() map[string]struct{} {
	m := make(map[string]struct{})
	sc := bufio.NewScanner(strings.NewReader(commonPasswordsRaw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m[strings.ToLower(line)] = struct{}{}
	}
	return m
}

// ValidatePassword enforces the password policy: a minimum length, rejection of
// known-common/breached passwords, and rejection of trivially predictable
// strings. It is a floor, not a strength oracle.
func ValidatePassword(pw string) error {
	if len([]rune(pw)) < MinPasswordLength {
		return ErrPasswordTooShort
	}
	if _, ok := commonPasswords[strings.ToLower(pw)]; ok {
		return ErrPasswordCommon
	}
	if isTrivial(pw) {
		return ErrPasswordTrivial
	}
	return nil
}

func isTrivial(pw string) bool {
	runes := []rune(pw)
	if len(runes) < 2 {
		return true
	}
	// All identical runes (e.g. "aaaaaa").
	allSame := true
	for i := 1; i < len(runes); i++ {
		if runes[i] != runes[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return true
	}
	// Strictly ascending or descending consecutive code points (e.g. "123456",
	// "abcdef", "fedcba").
	asc, desc := true, true
	for i := 1; i < len(runes); i++ {
		if runes[i] != runes[i-1]+1 {
			asc = false
		}
		if runes[i] != runes[i-1]-1 {
			desc = false
		}
	}
	return asc || desc
}

// MeetsKVMRecommendation reports whether pw satisfies the stronger advisory
// guidance for KVM-capable groups (>= 12 chars and otherwise valid). Advisory
// only — callers nudge, they do not hard-block on this.
func MeetsKVMRecommendation(pw string) bool {
	if len([]rune(pw)) < KVMRecommendedLength {
		return false
	}
	return ValidatePassword(pw) == nil
}
