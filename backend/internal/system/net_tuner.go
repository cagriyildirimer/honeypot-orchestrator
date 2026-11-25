package system

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"honeypot-orchestrator/backend/internal/logger"
)

type PortProto struct {
	Port  int
	Proto string
}

func runCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	return cmd.Run()
}

func SetupFirewall(activePorts []PortProto, webPort *int) {
	runCommand("iptables", "-N", "HONEYPOT_INPUT")
	runCommand("iptables", "-N", "HONEYPOT_BLACKLIST")

	runCommand("iptables", "-F", "HONEYPOT_INPUT")

	err := runCommand("iptables", "-C", "INPUT", "-j", "HONEYPOT_INPUT")
	if err != nil {
		runCommand("iptables", "-I", "INPUT", "1", "-j", "HONEYPOT_INPUT")
	}

	runCommand("iptables", "-A", "HONEYPOT_INPUT", "-i", "lo", "-j", "ACCEPT")

	runCommand("iptables", "-A", "HONEYPOT_INPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")

	if webPort != nil {
		runCommand("iptables", "-A", "HONEYPOT_INPUT", "-p", "tcp", "--dport", strconv.Itoa(*webPort), "-j", "ACCEPT")
	}

	runCommand("iptables", "-A", "HONEYPOT_INPUT", "-j", "HONEYPOT_BLACKLIST")

	for _, p := range activePorts {
		runCommand("iptables", "-A", "HONEYPOT_INPUT", "-p", p.Proto, "--dport", strconv.Itoa(p.Port), "-j", "ACCEPT")
	}

	runCommand("iptables", "-A", "HONEYPOT_INPUT", "-p", "tcp", "-j", "DROP")
	runCommand("iptables", "-A", "HONEYPOT_INPUT", "-p", "udp", "-j", "DROP")
	runCommand("iptables", "-A", "HONEYPOT_INPUT", "-p", "icmp", "-j", "DROP")
}

// removeLegacyNFQueueRule deletes the SYN-ACK NFQUEUE rule installed by
// earlier versions. That rule sent every outgoing SYN-ACK to a userspace queue
// whose consumer accepted packets unmodified; without --queue-bypass, any
// failure of the consumer dropped all TCP handshakes (decoys and panel alike).
func removeLegacyNFQueueRule() {
	for i := 0; i < 16; i++ {
		if err := runCommand("iptables", "-D", "OUTPUT", "-p", "tcp", "--tcp-flags", "SYN,ACK", "SYN,ACK", "-j", "NFQUEUE", "--queue-num", "1"); err != nil {
			return
		}
	}
}

const fingerprintChain = "HONEYPOT_FP"

// windowsFingerprintRules are appended to the mangle HONEYPOT_FP chain for the
// windows_server profile. The linux profile leaves the chain empty (kernel defaults).
var windowsFingerprintRules = []struct {
	label string
	args  []string
}{
	{"ttl=128", []string{"-j", "TTL", "--ttl-set", "128"}},
	{"tcp_timestamps=stripped", []string{"-p", "tcp", "-j", "TCPOPTSTRIP", "--strip-options", "timestamp"}},
	{"tcp_ecn=removed", []string{"-p", "tcp", "-j", "ECN", "--ecn-tcp-remove"}},
}

// ApplyFingerprintMangle (re)builds the outgoing fingerprint chain in the mangle table.
func ApplyFingerprintMangle(isWindows bool) (applied []string, failed []string) {
	runCommand("iptables", "-t", "mangle", "-N", fingerprintChain)
	if err := runCommand("iptables", "-t", "mangle", "-F", fingerprintChain); err != nil {
		return nil, []string{fmt.Sprintf("mangle chain %s (%v)", fingerprintChain, err)}
	}
	if err := runCommand("iptables", "-t", "mangle", "-C", "OUTPUT", "-j", fingerprintChain); err != nil {
		if err := runCommand("iptables", "-t", "mangle", "-I", "OUTPUT", "1", "-j", fingerprintChain); err != nil {
			return nil, []string{fmt.Sprintf("mangle OUTPUT hook (%v)", err)}
		}
	}
	if !isWindows {
		return nil, nil
	}
	for _, rule := range windowsFingerprintRules {
		args := append([]string{"-t", "mangle", "-A", fingerprintChain}, rule.args...)
		if err := runCommand("iptables", args...); err != nil {
			failed = append(failed, fmt.Sprintf("iptables mangle %s (%v)", rule.label, err))
		} else {
			applied = append(applied, "iptables:"+rule.label)
		}
	}
	return applied, failed
}

func CleanupFirewall() {
	runCommand("iptables", "-t", "mangle", "-D", "OUTPUT", "-j", fingerprintChain)
	runCommand("iptables", "-t", "mangle", "-F", fingerprintChain)
	runCommand("iptables", "-t", "mangle", "-X", fingerprintChain)
	runCommand("iptables", "-D", "INPUT", "-j", "HONEYPOT_INPUT")
	runCommand("iptables", "-F", "HONEYPOT_INPUT")
	runCommand("iptables", "-X", "HONEYPOT_INPUT")
	runCommand("iptables", "-F", "HONEYPOT_BLACKLIST")
	runCommand("iptables", "-X", "HONEYPOT_BLACKLIST")
	log.Println("Honeypot firewall cleanup completed.")
}

func ApplyProfileNetworkSettings(
	profileName string,
	eventLogger *logger.EventLogger,
	activePorts []PortProto,
	webPort int,
	webEnabled bool,
) {
	isWindows := profileName == "windows_server"
	targetTTL := "64"
	if isWindows {
		targetTTL = "128"
	}
	targetTimestamps := "1"
	if isWindows {
		targetTimestamps = "0"
	}
	targetRmem := "4096 87380 16777216"
	if isWindows {
		targetRmem = "4096 65536 12582912"
	}
	targetWmem := "4096 65536 16777216"
	if isWindows {
		targetWmem = "4096 65536 12582912"
	}
	targetECN := "2"
	if isWindows {
		targetECN = "0"
	}
	targetDSACK := "1"
	if isWindows {
		targetDSACK = "0"
	}
	targetFACK := "1"
	if isWindows {
		targetFACK = "0"
	}

	sysctlPaths := map[string][]string{
		"net.ipv4.ip_default_ttl":     {"/proc/sys/net/ipv4/ip_default_ttl", targetTTL},
		"net.ipv4.tcp_timestamps":     {"/proc/sys/net/ipv4/tcp_timestamps", targetTimestamps},
		"net.ipv4.tcp_window_scaling": {"/proc/sys/net/ipv4/tcp_window_scaling", "1"},
		"net.ipv4.tcp_sack":           {"/proc/sys/net/ipv4/tcp_sack", "1"},
		"net.ipv4.tcp_ecn":            {"/proc/sys/net/ipv4/tcp_ecn", targetECN},
		"net.ipv4.tcp_dsack":          {"/proc/sys/net/ipv4/tcp_dsack", targetDSACK},
		"net.ipv4.tcp_fack":           {"/proc/sys/net/ipv4/tcp_fack", targetFACK},
		"net.ipv4.tcp_rmem":           {"/proc/sys/net/ipv4/tcp_rmem", targetRmem},
		"net.ipv4.tcp_wmem":           {"/proc/sys/net/ipv4/tcp_wmem", targetWmem},
	}

	var modifiedParams []string
	var failedParams []string
	readOnlySysctls := 0

	for name, pair := range sysctlPaths {
		path := pair[0]
		val := pair[1]
		err := os.WriteFile(path, []byte(val), 0644)
		if err != nil {
			if errors.Is(err, syscall.EROFS) {
				// Expected without --privileged: Docker mounts /proc/sys read-only.
				readOnlySysctls++
				continue
			}
			failedParams = append(failedParams, fmt.Sprintf("%s (%v)", name, err))
		} else {
			modifiedParams = append(modifiedParams, fmt.Sprintf("%s=%s", name, val))
		}
	}

	// TTL / TCP timestamp / ECN fingerprint via iptables mangle. Needs only
	// NET_ADMIN, so it works in unprivileged containers where sysctls are read-only.
	mangleApplied, mangleFailed := ApplyFingerprintMangle(isWindows)
	modifiedParams = append(modifiedParams, mangleApplied...)
	failedParams = append(failedParams, mangleFailed...)

	if readOnlySysctls > 0 {
		log.Printf("Network tuning: %d sysctls are read-only in this container (not privileged); using iptables mangle rules for TTL/timestamps/ECN.\n", readOnlySysctls)
	}

	if len(failedParams) > 0 {
		summary := fmt.Sprintf("Failed to apply some network fingerprint adjustments: %s. Check if container runs as root and has NET_ADMIN capability.", strings.Join(failedParams, ", "))
		log.Println("Warning:", summary)
		eventLogger.Log(map[string]interface{}{
			"service":       "orchestrator",
			"event_type":    "network_tuning_warning",
			"summary":       summary,
			"failed_params": failedParams,
		})
	}

	if len(modifiedParams) > 0 {
		summary := fmt.Sprintf("Applied network fingerprint adjustments: %s.", strings.Join(modifiedParams, ", "))
		log.Println(summary)
		eventLogger.Log(map[string]interface{}{
			"service":         "orchestrator",
			"event_type":      "network_tuning_applied",
			"summary":         summary,
			"profile":         profileName,
			"modified_params": modifiedParams,
		})
	}

	var wPort *int
	if webEnabled {
		wPort = &webPort
	}
	SetupFirewall(activePorts, wPort)
	removeLegacyNFQueueRule()
}

func ApplyFirewallRule(ipOrMac string) {
	if net.ParseIP(ipOrMac) != nil {
		runCommand("iptables", "-A", "HONEYPOT_BLACKLIST", "-s", ipOrMac, "-j", "DROP")
	} else if strings.Contains(ipOrMac, ":") {
		runCommand("iptables", "-A", "HONEYPOT_BLACKLIST", "-m", "mac", "--mac-source", ipOrMac, "-j", "DROP")
	} else {
		runCommand("iptables", "-A", "HONEYPOT_BLACKLIST", "-s", ipOrMac, "-j", "DROP")
	}
}

func RemoveFirewallRule(ipOrMac string) {
	if net.ParseIP(ipOrMac) != nil {
		runCommand("iptables", "-D", "HONEYPOT_BLACKLIST", "-s", ipOrMac, "-j", "DROP")
	} else if strings.Contains(ipOrMac, ":") {
		runCommand("iptables", "-D", "HONEYPOT_BLACKLIST", "-m", "mac", "--mac-source", ipOrMac, "-j", "DROP")
	} else {
		runCommand("iptables", "-D", "HONEYPOT_BLACKLIST", "-s", ipOrMac, "-j", "DROP")
	}
}
