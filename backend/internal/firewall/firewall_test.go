package firewall

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"honeypot-orchestrator/backend/internal/config"
)

func TestParseAllowList(t *testing.T) {
	got, err := ParseAllowList(" postgres:5432 , siem.local:514/udp,")
	if err != nil || len(got) != 2 || got[1].Proto != "udp" || got[1].Port != 514 {
		t.Fatalf("got %+v %v", got, err)
	}
	for _, bad := range []string{"postgres", "x:0", "x:70000", "x:22/icmp", ":22"} {
		if _, err := ParseAllowList(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestEgressRulesOrder(t *testing.T) {
	allow := []Allow{{Host: "postgres", IP: netip.MustParseAddr("172.20.0.2"), Port: 5432, Proto: "tcp"}}
	rules := EgressRules("C", allow, "20/minute")
	joined := make([]string, len(rules))
	for i, r := range rules {
		joined[i] = strings.Join(r, " ")
	}
	idx := func(sub string) int {
		for i, j := range joined {
			if strings.Contains(j, sub) {
				return i
			}
		}
		t.Fatalf("missing rule %q in %v", sub, joined)
		return -1
	}
	// Replies first, the allowed internal service before the private-range
	// reject, the LAN reject before the public HTTP(S) allowance, and a
	// final reject for everything else.
	if !(idx("ESTABLISHED") < idx("172.20.0.2/32") && idx("172.20.0.2/32") < idx("172.16.0.0/12") &&
		idx("192.168.0.0/16") < idx("--dports 80,443") && idx("169.254.0.0/16") < idx("--dports 80,443")) {
		t.Fatalf("bad order: %v", joined)
	}
	if last := joined[len(joined)-1]; last != "-A C -j "+denyOtherChain {
		t.Fatalf("last rule %q", last)
	}
	for _, j := range joined {
		if strings.Contains(j, "--dports") && !strings.Contains(j, "--limit 20/minute") {
			t.Fatalf("fetch rule without rate limit: %s", j)
		}
	}
	// Fetching off: no outbound HTTP(S) at all.
	for _, r := range EgressRules("C", nil, "") {
		if strings.Contains(strings.Join(r, " "), "80,443") {
			t.Fatal("HTTP(S) allowed with fetching off")
		}
	}
}

func TestResolveKeepsIPv4AndReportsMissing(t *testing.T) {
	lookup := func(h string) ([]net.IP, error) {
		if h == "postgres" {
			return []net.IP{net.ParseIP("172.20.0.2"), net.ParseIP("fd00::2")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	got, missing := resolve([]hostPort{{"postgres", 5432, "tcp"}, {"honeypot-sandbox", 7022, "tcp"}, {"10.1.1.1", 514, "udp"}}, lookup)
	if len(got) != 2 || len(missing) != 1 || missing[0] != "honeypot-sandbox" {
		t.Fatalf("got %+v missing %v", got, missing)
	}
}

func TestParseSIEMTargets(t *testing.T) {
	val := `{"configs":[{"enabled":true,"host":"https://siem.example:8088/services","port":8088,"protocol":"http"},
		{"enabled":true,"host":"10.0.0.5","port":514,"protocol":"udp"},{"enabled":false,"host":"x","port":1,"protocol":"tcp"}]}`
	got := parseSIEMTargets(val)
	if len(got) != 2 || got[0].Host != "siem.example" || got[0].Port != 8088 || got[1].Proto != "udp" {
		t.Fatalf("got %+v", got)
	}
}

func TestInputPorts(t *testing.T) {
	app := &config.AppConfig{Services: map[string]config.ServiceConfig{
		"ssh_linux": {Port: 2222}, "dns_windows": {Port: 1053}, "llmnr_windows": {Port: 5355},
	}}
	got := inputPorts(app, []string{"ssh_linux", "dns_windows", "llmnr_windows", "unknown"})
	if len(got) != 3 || got[0].Port != 1053 || got[0].Proto != "udp" || got[1].Proto != "tcp" || got[2].Proto != "udp" {
		t.Fatalf("got %+v", got)
	}
}

// installChain must hook the new rules in before the old chain goes away.
func TestInstallChainNoGap(t *testing.T) {
	var calls []string
	run := func(bin string, args ...string) error {
		c := strings.Join(args, " ")
		calls = append(calls, c)
		if strings.HasPrefix(c, "-D OUTPUT -j HONEYPOT_EGRESS") && !strings.Contains(c, "_N") {
			// the old hook exists once
			for _, p := range calls[:len(calls)-1] {
				if p == c {
					return errors.New("gone")
				}
			}
		}
		return nil
	}
	if err := installChain(run, "iptables", "OUTPUT", "HONEYPOT_EGRESS", [][]string{{"-A", "HONEYPOT_EGRESS", "-j", "ACCEPT"}}); err != nil {
		t.Fatal(err)
	}
	pos := func(s string) int {
		for i, c := range calls {
			if c == s {
				return i
			}
		}
		t.Fatalf("missing %q in %v", s, calls)
		return -1
	}
	if !(pos("-A HONEYPOT_EGRESS_N -j ACCEPT") < pos("-I OUTPUT 1 -j HONEYPOT_EGRESS_N") &&
		pos("-I OUTPUT 1 -j HONEYPOT_EGRESS_N") < pos("-D OUTPUT -j HONEYPOT_EGRESS") &&
		pos("-D OUTPUT -j HONEYPOT_EGRESS") < pos("-E HONEYPOT_EGRESS_N HONEYPOT_EGRESS")) {
		t.Fatalf("unsafe order: %v", calls)
	}
}
