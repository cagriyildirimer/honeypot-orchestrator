package udp

import (
	"net"
	"os"
	"strings"

	"honeypot-orchestrator/backend/internal/profiles"
)

// isDecoyName reports whether a queried name belongs to the persona's decoy
// list (profile NameResolution.DecoyNames plus HONEYPOT_NAME_DECOYS). Only
// these names are answered by LLMNR / NBT-NS (D-55); answering every name is
// Responder-style poisoning and breaks name resolution on a real LAN.
func isDecoyName(prof *profiles.HoneypotProfile, name string) bool {
	name = normalizeQueryName(name)
	if name == "" {
		return false
	}
	var names []string
	if prof != nil {
		names = append(names, prof.NameResolution.DecoyNames...)
	}
	if extra := os.Getenv("HONEYPOT_NAME_DECOYS"); extra != "" {
		names = append(names, strings.Split(extra, ",")...)
	}
	for _, n := range names {
		if n = normalizeQueryName(n); n != "" && n == name {
			return true
		}
	}
	return false
}

// normalizeQueryName lowercases a name and keeps its first label, so that
// "WIN-SRV2019", "win-srv2019." and "win-srv2019.corp.local" all match.
func normalizeQueryName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, ".")
	if i := strings.IndexByte(name, '.'); i >= 0 {
		name = name[:i]
	}
	return name
}

// routeLookup returns the local address the kernel would use to reach dst.
// Connecting a UDP socket only selects a route; nothing is sent.
var routeLookup = func(dst net.IP) net.IP {
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: dst, Port: 9})
	if err != nil {
		return nil
	}
	defer c.Close()
	if la, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return la.IP.To4()
	}
	return nil
}

// answerIPv4 picks the address to put in an A record. Previously a
// 0.0.0.0 bind answered 127.0.0.1, sending clients to themselves (D-55).
// Order: HONEYPOT_LAN_IP, the bind address when it is specific, then the
// local address routed towards the querier. nil means "do not answer".
func answerIPv4(bindHost string, src *net.UDPAddr) net.IP {
	if v := strings.TrimSpace(os.Getenv("HONEYPOT_LAN_IP")); v != "" {
		if ip := net.ParseIP(v).To4(); ip != nil && !ip.IsUnspecified() {
			return ip
		}
	}
	if ip := net.ParseIP(bindHost).To4(); ip != nil && !ip.IsUnspecified() {
		return ip
	}
	if src == nil || src.IP.To4() == nil {
		return nil
	}
	ip := routeLookup(src.IP.To4())
	if ip == nil || ip.IsUnspecified() {
		return nil
	}
	return ip
}
