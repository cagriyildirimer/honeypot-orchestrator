package web

import (
	"testing"
	"time"
)

func TestResolveClientIP(t *testing.T) {
	proxies := parseProxyList("")
	cases := []struct {
		name, remote, xreal, want string
	}{
		{"direct public client ignores header", "203.0.113.7:5555", "1.2.3.4", "203.0.113.7"},
		{"trusted nginx forwards real ip", "172.18.0.5:40000", "198.51.100.20", "198.51.100.20"},
		{"trusted proxy with garbage header", "172.18.0.5:40000", "<script>", "172.18.0.5"},
		{"trusted proxy with list header", "172.18.0.5:40000", "1.1.1.1, 2.2.2.2", "172.18.0.5"},
		{"trusted proxy without header", "127.0.0.1:1234", "", "127.0.0.1"},
		{"ipv4-mapped peer", "[::ffff:203.0.113.7]:80", "9.9.9.9", "203.0.113.7"},
		{"unparseable remote", "garbage", "", "unknown"},
	}
	for _, c := range cases {
		if got := resolveClientIP(c.remote, c.xreal, proxies); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestParseProxyListNoneAndCustom(t *testing.T) {
	if got := resolveClientIP("127.0.0.1:1", "8.8.8.8", parseProxyList("none")); got != "127.0.0.1" {
		t.Fatalf("none should trust nothing, got %q", got)
	}
	custom := parseProxyList("10.9.0.1, 192.0.2.0/24, bogus")
	if len(custom) != 2 {
		t.Fatalf("expected 2 valid entries, got %d", len(custom))
	}
	if got := resolveClientIP("10.9.0.1:1", "8.8.8.8", custom); got != "8.8.8.8" {
		t.Fatalf("single-IP proxy entry should be trusted, got %q", got)
	}
	if got := resolveClientIP("172.18.0.5:1", "8.8.8.8", custom); got != "172.18.0.5" {
		t.Fatalf("defaults must not apply when custom list is set, got %q", got)
	}
}

func TestPruneLoginAttempts(t *testing.T) {
	s := &Server{loginAttempts: map[string][]time.Time{}}
	now := time.Now()
	s.loginAttempts["old"] = []time.Time{now.Add(-10 * time.Minute)}
	s.loginAttempts["fresh"] = []time.Time{now.Add(-10 * time.Minute), now.Add(-time.Minute)}
	s.pruneLoginAttempts(now)
	if _, ok := s.loginAttempts["old"]; ok {
		t.Fatal("stale entry should be removed")
	}
	if len(s.loginAttempts["fresh"]) != 1 {
		t.Fatalf("expected 1 recent attempt, got %d", len(s.loginAttempts["fresh"]))
	}
}
