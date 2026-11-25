package defense

import (
	"sync"
	"testing"
	"time"
)

func newTestDS(cfg AutoBanConfig) (*DefenseSystem, *[]string, *sync.Mutex) {
	var mu sync.Mutex
	var banned []string
	ds := &DefenseSystem{
		cfg:         cfg,
		blocked:     map[string]time.Time{},
		whitelist:   map[string]struct{}{},
		hits:        map[string][]time.Time{},
		syncNow:     make(chan struct{}, 1),
		autoEnabled: true,
	}
	ds.banFn = func(ip string, _ time.Time) {
		mu.Lock()
		banned = append(banned, ip)
		mu.Unlock()
	}
	return ds, &banned, &mu
}

func TestNormalizeTarget(t *testing.T) {
	ok := map[string]string{
		"203.0.113.9":        "203.0.113.9",
		" 203.0.113.9 ":      "203.0.113.9",
		"::ffff:203.0.113.9": "203.0.113.9",
		"2001:DB8::1":        "2001:db8::1",
		"198.51.100.7/24":    "198.51.100.0/24",
		"AA:BB:CC:DD:EE:FF":  "aa:bb:cc:dd:ee:ff",
	}
	for in, want := range ok {
		got, err := NormalizeTarget(in)
		if err != nil || got != want {
			t.Errorf("NormalizeTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "evil.example.com", "1.2.3.4; rm -rf /", "-j ACCEPT", "fe80::1%eth0", "1.2.3"} {
		if _, err := NormalizeTarget(bad); err == nil {
			t.Errorf("NormalizeTarget(%q) accepted", bad)
		}
	}
}

func TestOnlySuspiciousEventsCount(t *testing.T) {
	ds, banned, mu := newTestDS(AutoBanConfig{Threshold: 3, Window: time.Minute, TTL: time.Hour})
	for i := 0; i < 50; i++ {
		ds.RecordSuspiciousEvent("203.0.113.9", "connection")
		ds.RecordSuspiciousEvent("203.0.113.9", "ssh_command")
	}
	if ds.IsBlacklisted("203.0.113.9") {
		t.Fatal("plain connections / post-login commands must not trigger a ban")
	}
	for i := 0; i < 3; i++ {
		ds.RecordSuspiciousEvent("203.0.113.9", "login_attempt")
	}
	if !ds.IsBlacklisted("203.0.113.9") {
		t.Fatal("threshold of login attempts should ban")
	}
	ds.RecordSuspiciousEvent("203.0.113.9", "login_attempt") // already banned: no second ban
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(*banned) != 1 {
		t.Fatalf("expected exactly one persisted ban, got %v", *banned)
	}
}

func TestAutoBanDisabledWhitelistAndLoopback(t *testing.T) {
	ds, _, _ := newTestDS(AutoBanConfig{Threshold: 1, Window: time.Minute, TTL: time.Hour})
	ds.autoEnabled = false
	ds.RecordSuspiciousEvent("203.0.113.9", "login_attempt")
	if ds.IsBlacklisted("203.0.113.9") {
		t.Fatal("auto-ban disabled must not ban")
	}
	ds.autoEnabled = true
	ds.whitelist["198.51.100.1"] = struct{}{}
	ds.RecordSuspiciousEvent("198.51.100.1", "login_attempt")
	ds.RecordSuspiciousEvent("127.0.0.1", "login_attempt")
	if ds.IsBlacklisted("198.51.100.1") || ds.IsBlacklisted("127.0.0.1") {
		t.Fatal("whitelisted / loopback sources must never be banned")
	}
	// Private LAN attackers are valid targets in LAN mode.
	ds.RecordSuspiciousEvent("192.168.1.50", "login_attempt")
	if !ds.IsBlacklisted("192.168.1.50") {
		t.Fatal("LAN source should be bannable")
	}
}

func TestBanExpiresAndWindowSlides(t *testing.T) {
	ds, _, _ := newTestDS(AutoBanConfig{Threshold: 2, Window: 50 * time.Millisecond, TTL: time.Hour})
	ds.RecordSuspiciousEvent("203.0.113.9", "login_attempt")
	time.Sleep(80 * time.Millisecond)
	ds.RecordSuspiciousEvent("203.0.113.9", "login_attempt")
	if ds.IsBlacklisted("203.0.113.9") {
		t.Fatal("hits outside the window must not add up")
	}

	ds.blocked["198.51.100.2"] = time.Now().Add(-time.Second)
	if ds.IsBlacklisted("198.51.100.2") {
		t.Fatal("expired ban still enforced")
	}
	ds.blocked["198.51.100.3"] = time.Time{}
	if !ds.IsBlacklisted("198.51.100.3") {
		t.Fatal("permanent ban not enforced")
	}
	if got := ds.activeTargets(); len(got) != 1 || got[0] != "198.51.100.3" {
		t.Fatalf("activeTargets should skip expired bans: %v", got)
	}
}

func TestCIDRAndMappedLookup(t *testing.T) {
	ds, _, _ := newTestDS(DefaultAutoBanConfig())
	ds.setBlockedLocked(map[string]time.Time{"198.51.100.0/24": {}})
	if !ds.IsBlacklisted("198.51.100.77") || !ds.IsBlacklisted("::ffff:198.51.100.77") {
		t.Fatal("CIDR ban not applied")
	}
	if ds.IsBlacklisted("198.51.101.1") {
		t.Fatal("CIDR ban too broad")
	}
}
