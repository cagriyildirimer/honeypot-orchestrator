package web

import (
	"strings"
	"testing"
)

func f64(v float64) *float64 { return &v }

func TestClassifyAttacker(t *testing.T) {
	cases := []struct {
		name string
		a    attackerSummary
		s    attackerSignals
		want string
	}{
		{"bait user", attackerSummary{Logins: 1, Commands: 2}, attackerSignals{BreadcrumbUsed: 1}, ClassHuman},
		{"typist", attackerSummary{Logins: 1, Commands: 6},
			attackerSignals{InteractiveCommands: 6, Keystrokes: 120, KeystrokeGapMs: f64(180), CommandGapSec: f64(6),
				ClientVersions: []string{"SSH-2.0-OpenSSH_9.6"}}, ClassHuman},
		{"telnet person", attackerSummary{Logins: 1, Commands: 5},
			attackerSignals{InteractiveCommands: 5, BulkInputs: 5, CommandGapSec: f64(8), BreadcrumbRead: 1}, ClassLikelyHuman},
		{"go bot exec", attackerSummary{LoginAttempts: 3, Logins: 1, Commands: 4},
			attackerSignals{ExecCommands: 4, DistinctPasswords: 3, ClientVersions: []string{"SSH-2.0-Go"}}, ClassBot},
		{"sprayer", attackerSummary{LoginAttempts: 300},
			attackerSignals{DistinctPasswords: 250, ClientVersions: []string{"SSH-2.0-libssh_0.9.6"}}, ClassBot},
		{"scripted shell", attackerSummary{Logins: 1, Commands: 10},
			attackerSignals{InteractiveCommands: 10, BulkInputs: 10, CommandGapSec: f64(0.05)}, ClassBot},
		{"port probe", attackerSummary{Events: 3}, attackerSignals{}, ClassScanner},
		{"web exploit", attackerSummary{Events: 2, Payloads: 1}, attackerSignals{}, ClassBot},
		{"one login try", attackerSummary{LoginAttempts: 1}, attackerSignals{DistinctPasswords: 1}, ClassUnknown},
	}
	for _, c := range cases {
		class, score, reasons := classifyAttacker(c.a, c.s)
		if class != c.want {
			t.Errorf("%s: got %s (score %d, %s), want %s", c.name, class, score, strings.Join(reasons, "; "), c.want)
		}
		if len(reasons) == 0 {
			t.Errorf("%s: no reasons", c.name)
		}
	}
}

func TestClassFilter(t *testing.T) {
	if !classFilter("real", ClassLikelyHuman) || classFilter("real", ClassUnknown) || classFilter("real", ClassBot) {
		t.Fatal("real filter")
	}
	if !classFilter("noise", ClassScanner) || !classFilter("", ClassBot) || !classFilter("BOT", ClassBot) {
		t.Fatal("other filters")
	}
}
