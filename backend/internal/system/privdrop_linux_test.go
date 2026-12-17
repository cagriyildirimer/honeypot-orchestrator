//go:build linux

package system

import "testing"

func TestParseUser(t *testing.T) {
	if u, g, err := ParseUser("65534:65534"); err != nil || u != 65534 || g != 65534 {
		t.Fatalf("got %d %d %v", u, g, err)
	}
	for _, bad := range []string{"", "0:0", "root", "65534", "1:x", "-1:5"} {
		if _, _, err := ParseUser(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
