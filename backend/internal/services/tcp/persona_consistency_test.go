package tcp

import (
	"strings"
	"testing"

	"honeypot-orchestrator/backend/internal/profiles"
)

// Every protocol of a profile must name the same host: a telnet banner,
// shell prompt, SMB server and LLMNR answer that disagree give it away.
func TestLinuxProfileNamesOneHost(t *testing.T) {
	prof := profiles.GetProfile("linux_server")
	host := linuxPersonaFor(prof).Hostname
	if host != prof.SMB.Hostname {
		t.Fatalf("persona %q, SMB %q", host, prof.SMB.Hostname)
	}
	if !strings.HasSuffix(prof.Telnet.Banner, "\r\n"+host+" login: ") {
		t.Fatalf("telnet banner %q does not name %q", prof.Telnet.Banner, host)
	}
	found := false
	for _, n := range prof.NameResolution.DecoyNames {
		found = found || strings.EqualFold(n, host)
	}
	if !found {
		t.Fatalf("LLMNR/NBT-NS decoy names %v miss %q", prof.NameResolution.DecoyNames, host)
	}
}
