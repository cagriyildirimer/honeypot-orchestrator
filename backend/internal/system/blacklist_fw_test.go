package system

import (
	"strings"
	"testing"
)

type fakeIPT struct {
	calls []string
	rules map[string]bool // "bin chain spec"
	noV6  bool
}

func (f *fakeIPT) run(name string, args ...string) error {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if f.noV6 && name == "ip6tables" {
		return errFake
	}
	if len(args) >= 2 && args[1] == blacklistChain {
		key := name + " " + strings.Join(args[2:], " ")
		switch args[0] {
		case "-A":
			f.rules[key] = true
		case "-D":
			delete(f.rules, key)
		case "-C":
			if !f.rules[key] {
				return errFake
			}
		case "-F":
			for k := range f.rules {
				if strings.HasPrefix(k, name+" ") {
					delete(f.rules, k)
				}
			}
		}
	}
	return nil
}

type fakeErr struct{}

func (fakeErr) Error() string { return "fake" }

var errFake = fakeErr{}

func TestBlacklistFirewallDiffSync(t *testing.T) {
	ipt := &fakeIPT{rules: map[string]bool{"iptables -s 192.0.2.1 -j DROP": true}}
	fw := &blacklistFirewall{run: ipt.run}

	fw.Sync([]string{"203.0.113.9", "2001:db8::1", "aa:bb:cc:dd:ee:ff"})
	want := []string{
		"iptables -s 203.0.113.9 -j DROP",
		"ip6tables -s 2001:db8::1 -j DROP",
		"iptables -m mac --mac-source aa:bb:cc:dd:ee:ff -j DROP",
		"ip6tables -m mac --mac-source aa:bb:cc:dd:ee:ff -j DROP",
	}
	for _, r := range want {
		if !ipt.rules[r] {
			t.Errorf("missing rule %q; have %v", r, ipt.rules)
		}
	}
	if ipt.rules["iptables -s 192.0.2.1 -j DROP"] {
		t.Error("first sync should flush stale rules from before the restart")
	}

	// Re-sync with the same set: no -A at all (no duplicates).
	ipt.calls = nil
	fw.Sync([]string{"203.0.113.9", "2001:db8::1", "aa:bb:cc:dd:ee:ff"})
	for _, c := range ipt.calls {
		if strings.Contains(c, " -A ") {
			t.Fatalf("unchanged set re-added a rule: %s", c)
		}
	}

	// Remove one, add one.
	fw.Sync([]string{"2001:db8::1", "198.51.100.0/24"})
	if ipt.rules["iptables -s 203.0.113.9 -j DROP"] {
		t.Error("removed ban still installed")
	}
	if !ipt.rules["iptables -s 198.51.100.0/24 -j DROP"] {
		t.Error("CIDR ban not installed")
	}
	if len(ipt.rules) != 2 {
		t.Errorf("unexpected rule set: %v", ipt.rules)
	}
}

func TestBlacklistFirewallWithoutIPv6(t *testing.T) {
	ipt := &fakeIPT{rules: map[string]bool{}, noV6: true}
	fw := &blacklistFirewall{run: ipt.run}
	fw.Sync([]string{"203.0.113.9", "2001:db8::1"})
	if !ipt.rules["iptables -s 203.0.113.9 -j DROP"] {
		t.Fatal("IPv4 ban missing")
	}
	for _, c := range ipt.calls {
		if strings.HasPrefix(c, "ip6tables -A") {
			t.Fatalf("should not try ip6tables rules when unavailable: %s", c)
		}
	}
}
