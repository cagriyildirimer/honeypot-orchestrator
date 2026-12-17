package tcp

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"honeypot-orchestrator/backend/internal/profiles"
)

// Attacker filesystems are shared by every Linux-shell service of a host
// persona, so a file dropped over SSH is there when the same attacker comes
// back over telnet, as it would be on one real machine.
var (
	linuxOverlaysMu sync.Mutex
	linuxOverlays   = map[string]*vfsOverlays{}
)

const linuxOverlayMaxIPs = 512

func linuxPersonaFor(prof *profiles.HoneypotProfile) linuxPersona {
	host := ""
	if prof != nil {
		host = prof.SMB.Hostname
	}
	return newLinuxPersona(host)
}

func linuxFSFor(p linuxPersona, srcIP string) *VFS {
	linuxOverlaysMu.Lock()
	ov, ok := linuxOverlays[p.Hostname]
	if !ok {
		ov = newVFSOverlays(linuxBaseFS(p), linuxOverlayMaxIPs)
		linuxOverlays[p.Hostname] = ov
	}
	linuxOverlaysMu.Unlock()
	return ov.get(srcIP)
}

// newSessionShell builds the emulated bash for one login. logEvent and
// commandEvent receive nested commands and download captures.
func newSessionShell(prof *profiles.HoneypotProfile, user, srcIP string, srcPort int,
	logEvent func(string, map[string]interface{}), commandEvent string, win *termInfo) *LinuxShell {
	p := linuxPersonaFor(prof)
	sh := NewLinuxShell(p, linuxFSFor(p, srcIP), user, srcIP, srcPort)
	name := ""
	if prof != nil {
		name = prof.Name
	}
	sh.LogEvent = logEvent
	sh.CommandEvent = commandEvent
	sh.BaseFields = map[string]interface{}{"src_ip": srcIP, "src_port": srcPort, "profile": name, "username": user}
	if win != nil {
		sh.Win = win
		if term, _, _ := win.get(); term != "" {
			sh.Vars["TERM"] = term
		}
	}
	if commandEvent != "ssh_command" {
		// Only an SSH login sets these; a telnet shell with them is a tell.
		delete(sh.Vars, "SSH_CLIENT")
		delete(sh.Vars, "SSH_CONNECTION")
	}
	return sh
}

// lastAdminLogin is the previous interactive login that `last` and the
// login banner both report.
func (p linuxPersona) lastAdminLogin() time.Time {
	return p.Boot.Add(26 * time.Hour)
}

// linuxMOTD is what pam_motd prints on an Ubuntu 22.04 login.
func linuxMOTD(p linuxPersona) string {
	now := time.Now().UTC()
	return fmt.Sprintf(`Welcome to Ubuntu 22.04.3 LTS (GNU/Linux %s x86_64)

 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/advantage

  System information as of %s

  System load:  0.08               Processes:             112
  Usage of /:   23.4%% of 39.12GB   Users logged in:       0
  Memory usage: 11%%                IPv4 address for eth0: %s
  Swap usage:   0%%

Expanded Security Maintenance for Applications is not enabled.

0 updates can be applied immediately.

Enable ESM Apps to receive additional future security updates.
See https://ubuntu.com/esm or run: sudo pro status


Last login: %s from 192.168.1.15
`, p.Kernel, now.Format("Mon Jan _2 03:04:05 PM MST 2006"), p.IP, p.lastAdminLogin().Format("Mon Jan _2 15:04:05 2006"))
}

// crlf converts bare LF to CRLF for a terminal in raw mode.
func crlf(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	return []byte(strings.ReplaceAll(s, "\n", "\r\n"))
}
