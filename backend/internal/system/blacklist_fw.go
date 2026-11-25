package system

import (
	"log"
	"net"
	"net/netip"
	"sync"
)

const blacklistChain = "HONEYPOT_BLACKLIST"

// blacklistFirewall mirrors the database blacklist into iptables/ip6tables.
// It keeps track of what it installed and only applies the difference, so a
// target is never added twice and removed bans really disappear. The first
// sync after start (or after CleanupFirewall) flushes the chains, which also
// reloads bans that were lost when the container restarted.
type blacklistFirewall struct {
	mu       sync.Mutex
	run      func(name string, args ...string) error
	applied  map[string]bool
	ready    bool
	v6       bool
	v6Warned bool
}

var defaultBlacklistFW = &blacklistFirewall{run: runCommand}

// SyncBlacklistFirewall installs DROP rules for exactly the given targets.
// It is meant to be called from the defense sync loop on decoy nodes.
func SyncBlacklistFirewall(targets []string) {
	defaultBlacklistFW.Sync(targets)
}

func resetBlacklistState() {
	defaultBlacklistFW.mu.Lock()
	defaultBlacklistFW.ready = false
	defaultBlacklistFW.applied = nil
	defaultBlacklistFW.mu.Unlock()
}

func (f *blacklistFirewall) init() {
	// IPv4: the chain is jumped to from HONEYPOT_INPUT (see SetupFirewall),
	// after the web panel ACCEPT so an admin cannot lock themselves out.
	f.run("iptables", "-N", blacklistChain)
	f.run("iptables", "-F", blacklistChain)

	// IPv6 has no HONEYPOT_INPUT chain, so hook the blacklist into INPUT
	// directly. Docker networks are often IPv4-only; then this just fails.
	f.v6 = false
	if f.run("ip6tables", "-N", blacklistChain) == nil || f.run("ip6tables", "-F", blacklistChain) == nil {
		f.run("ip6tables", "-F", blacklistChain)
		if f.run("ip6tables", "-C", "INPUT", "-j", blacklistChain) == nil ||
			f.run("ip6tables", "-I", "INPUT", "1", "-j", blacklistChain) == nil {
			f.v6 = true
		}
	}
	if !f.v6 && !f.v6Warned {
		log.Println("[DEFENSE] ip6tables unavailable; IPv6 bans are enforced in the application only (tarpit).")
		f.v6Warned = true
	}
	f.applied = make(map[string]bool)
	f.ready = true
}

// ruleArgs returns the iptables commands (binary + rule spec) for a target.
func (f *blacklistFirewall) ruleArgs(target string) [][]string {
	var spec []string
	var bins []string
	if addr, err := netip.ParseAddr(target); err == nil {
		spec = []string{"-s", target, "-j", "DROP"}
		bins = []string{familyBinary(addr)}
	} else if p, err := netip.ParsePrefix(target); err == nil {
		spec = []string{"-s", target, "-j", "DROP"}
		bins = []string{familyBinary(p.Addr())}
	} else if _, err := net.ParseMAC(target); err == nil {
		spec = []string{"-m", "mac", "--mac-source", target, "-j", "DROP"}
		bins = []string{"iptables", "ip6tables"}
	} else {
		return nil
	}
	var out [][]string
	for _, b := range bins {
		if b == "ip6tables" && !f.v6 {
			continue
		}
		out = append(out, append([]string{b}, spec...))
	}
	return out
}

func familyBinary(a netip.Addr) string {
	if a.Unmap().Is4() {
		return "iptables"
	}
	return "ip6tables"
}

func (f *blacklistFirewall) Sync(targets []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.ready {
		f.init()
	}

	want := make(map[string]bool, len(targets))
	for _, t := range targets {
		want[t] = true
	}

	for t := range f.applied {
		if want[t] {
			continue
		}
		for _, r := range f.ruleArgs(t) {
			f.run(r[0], append([]string{"-D", blacklistChain}, r[1:]...)...)
		}
		delete(f.applied, t)
	}

	for t := range want {
		if f.applied[t] {
			continue
		}
		rules := f.ruleArgs(t)
		if rules == nil {
			continue
		}
		ok := true
		for _, r := range rules {
			// -C first so a rule that survived (e.g. installed by another
			// process) is not duplicated.
			if f.run(r[0], append([]string{"-C", blacklistChain}, r[1:]...)...) == nil {
				continue
			}
			if err := f.run(r[0], append([]string{"-A", blacklistChain}, r[1:]...)...); err != nil {
				log.Printf("[DEFENSE] Failed to install firewall ban for %s: %v\n", t, err)
				ok = false
			}
		}
		if ok {
			f.applied[t] = true
		}
	}
}
