package database

import "testing"

// The decoy password is interpolated into ALTER ROLE, so only a quote-free
// alphabet may pass.
func TestDecoyPasswordValidation(t *testing.T) {
	for _, ok := range []string{"abcdefghijklmnop", "A1_b2-C3d4E5f6G7h8"} {
		if !decoyPasswordRe.MatchString(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"short", "abcdefghijklmnop'", "abcdefghijklmno p", "abcdefghijklmnop;DROP", "abcdefghijklmnop\\"} {
		if decoyPasswordRe.MatchString(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
