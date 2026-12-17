// Package firewall is the network guard of the decoy pod. It owns the
// network namespace the decoys run in and is the only process there with
// NET_ADMIN: a decoy that is fully compromised still cannot change what it
// may reach. It applies
//   - the egress filter: replies to attackers, the few internal services the
//     decoys need, and (when payload fetching is on) rate-limited HTTP(S) to
//     public addresses; everything else, in particular the LAN, is refused;
//   - the inbound allowlist of decoy ports and the blacklist;
//   - the OS fingerprint (TTL, TCP options) of the active profile.
package firewall

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const (
	egressChain = "HONEYPOT_EGRESS"
	// Two reject chains so the counters tell LAN probing from the rest.
	denyLANChain   = "HONEYPOT_EGRESS_LAN"
	denyOtherChain = "HONEYPOT_EGRESS_DENY"
)

// privateV4 are destinations a decoy must never open connections to except
// for an explicit allow entry: the LAN (lateral movement), cloud metadata,
// CGNAT, multicast and reserved space.
var privateV4 = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"224.0.0.0/4", "240.0.0.0/4",
}

// Allow is one internal destination the decoys need.
type Allow struct {
	Host  string // as configured, for logs
	IP    netip.Addr
	Port  int
	Proto string // tcp or udp
}

func (a Allow) key() string { return fmt.Sprintf("%s/%s:%d", a.Proto, a.IP, a.Port) }

// ParseAllowList parses "host:port[/udp],host:port" entries.
func ParseAllowList(s string) ([]hostPort, error) {
	var out []hostPort
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		proto := "tcp"
		if i := strings.LastIndex(item, "/"); i > 0 {
			proto = strings.ToLower(item[i+1:])
			item = item[:i]
		}
		host, port, err := net.SplitHostPort(item)
		if err != nil {
			return nil, fmt.Errorf("allow entry %q: %w", item, err)
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 || (proto != "tcp" && proto != "udp") || host == "" {
			return nil, fmt.Errorf("allow entry %q: invalid", item)
		}
		out = append(out, hostPort{Host: host, Port: p, Proto: proto})
	}
	return out, nil
}

type hostPort struct {
	Host  string
	Port  int
	Proto string
}

// resolve turns host entries into IPv4 allow rules; unresolvable hosts are
// skipped (and retried on the next refresh).
func resolve(entries []hostPort, lookup func(string) ([]net.IP, error)) ([]Allow, []string) {
	var out []Allow
	var missing []string
	seen := map[string]bool{}
	for _, e := range entries {
		var ips []net.IP
		if ip := net.ParseIP(e.Host); ip != nil {
			ips = []net.IP{ip}
		} else {
			var err error
			if ips, err = lookup(e.Host); err != nil || len(ips) == 0 {
				missing = append(missing, e.Host)
				continue
			}
		}
		for _, ip := range ips {
			a, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			a = a.Unmap()
			if !a.Is4() {
				continue
			}
			al := Allow{Host: e.Host, IP: a, Port: e.Port, Proto: e.Proto}
			if !seen[al.key()] {
				seen[al.key()] = true
				out = append(out, al)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	return out, missing
}

// EgressRules returns the IPv4 rules of chain (in order). fetchRate is an
// iptables limit such as "20/minute"; empty disables outbound HTTP(S).
func EgressRules(chain string, allow []Allow, fetchRate string) [][]string {
	r := [][]string{
		{"-A", chain, "-o", "lo", "-j", "ACCEPT"},
		{"-A", chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
	}
	for _, a := range allow {
		r = append(r, []string{"-A", chain, "-d", a.IP.String() + "/32", "-p", a.Proto, "--dport", strconv.Itoa(a.Port), "-j", "ACCEPT"})
	}
	for _, n := range privateV4 {
		r = append(r, []string{"-A", chain, "-d", n, "-j", denyLANChain})
	}
	if fetchRate != "" {
		r = append(r, []string{"-A", chain, "-p", "tcp", "-m", "multiport", "--dports", "80,443",
			"-m", "conntrack", "--ctstate", "NEW", "-m", "limit", "--limit", fetchRate, "--limit-burst", "10", "-j", "ACCEPT"})
	}
	r = append(r, []string{"-A", chain, "-j", denyOtherChain})
	return r
}

// EgressRulesV6: replies and loopback only. Decoys fetch over IPv4.
func EgressRulesV6(chain string) [][]string {
	return [][]string{
		{"-A", chain, "-o", "lo", "-j", "ACCEPT"},
		{"-A", chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		{"-A", chain, "-j", denyOtherChain},
	}
}
