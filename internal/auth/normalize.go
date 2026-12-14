package auth

import (
	"strings"

	"golang.org/x/text/unicode/norm"
)

// NormalizePassword applies Unicode NFC so a password typed the same way yields
// byte-identical input on every platform. This MUST be applied consistently
// before hashing (verifier) and before the PAKE, or devices/logins diverge.
func NormalizePassword(pw string) string {
	return norm.NFC.String(pw)
}

// NormalizeEmail lowercases, trims, and NFC-normalizes the email. The email is
// not a secret; it is context that binds a trust group.
func NormalizeEmail(email string) string {
	return norm.NFC.String(strings.ToLower(strings.TrimSpace(email)))
}
