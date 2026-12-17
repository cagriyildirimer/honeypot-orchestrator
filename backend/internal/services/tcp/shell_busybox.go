package tcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"path"
	"sort"
	"strings"
	"sync"

	"honeypot-orchestrator/backend/internal/services"
)

// IoT botnets (Mirai and its descendants) drive a telnet shell through
// BusyBox: they probe `/bin/busybox <RANDOM>` for "applet not found", read
// the ELF header of /bin/echo to pick the CPU architecture, then rebuild
// their binary with `echo -ne '\x..' >> file` (or tftp/wget) and run it.
// Each step has to look right, or the bot leaves before it drops anything.

const (
	elfMachineX86   = 0x03
	elfMachineAMD64 = 0x3e
)

// systemBinarySizes are the sizes of Ubuntu 22.04's binaries, shown by ls.
var systemBinarySizes = map[string]int{
	"bash": 1396520, "busybox": 2195104, "cat": 35280, "cp": 141824, "echo": 35120,
	"ls": 138216, "ps": 137640, "sh": 125688, "wget": 489464, "curl": 260328,
}

// elfStub is a system binary: a valid x86-64 ELF header (what bots read
// to choose their architecture) padded to the real size.
func elfStub(name string) []byte {
	size, ok := systemBinarySizes[name]
	if !ok {
		h := fnv.New32a()
		h.Write([]byte(name))
		size = 30000 + int(h.Sum32()%120000)&^7
	}
	b := make([]byte, size)
	copy(b, elfStubHeader())
	return b
}

func elfStubHeader() []byte {
	h := make([]byte, 64)
	copy(h, "\x7fELF")
	h[4], h[5], h[6] = 2, 1, 1 // 64-bit, little endian, version 1
	le := binary.LittleEndian
	le.PutUint16(h[16:], 3) // ET_DYN (PIE)
	le.PutUint16(h[18:], elfMachineAMD64)
	le.PutUint32(h[20:], 1)
	le.PutUint64(h[24:], 0x2cd0) // entry
	le.PutUint64(h[32:], 64)     // program headers
	le.PutUint64(h[40:], 33192)  // section headers
	le.PutUint16(h[52:], 64)
	le.PutUint16(h[54:], 56)
	le.PutUint16(h[56:], 13)
	le.PutUint16(h[58:], 64)
	le.PutUint16(h[60:], 31)
	le.PutUint16(h[62:], 30)
	return h
}

// isSystemStub reports whether data is one of our untouched binaries.
func isSystemStub(data []byte) bool {
	if len(data) < 64 || !bytes.Equal(data[:64], elfStubHeader()) {
		return false
	}
	for _, b := range data[64:] {
		if b != 0 {
			return false
		}
	}
	return true
}

// elfMachine returns e_machine of an ELF file, or 0.
func elfMachine(data []byte) uint16 {
	if len(data) < 20 || !bytes.HasPrefix(data, []byte("\x7fELF")) {
		return 0
	}
	if data[5] == 2 {
		return binary.BigEndian.Uint16(data[18:])
	}
	return binary.LittleEndian.Uint16(data[18:])
}

// termInfo is the attacker's terminal (type and window size), kept current
// by the protocol so `stty size` and $TERM tell the truth.
type termInfo struct {
	mu         sync.Mutex
	term       string
	cols, rows int
}

func newTermInfo(term string, cols, rows int) *termInfo {
	t := &termInfo{}
	t.set(term, cols, rows)
	return t
}

func (t *termInfo) set(term string, cols, rows int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if term != "" {
		t.term = term
	}
	if cols > 0 && rows > 0 && cols <= 1000 && rows <= 1000 {
		t.cols, t.rows = cols, rows
	}
	if t.cols == 0 {
		t.cols, t.rows = 80, 24
	}
}

func (t *termInfo) get() (string, int, int) {
	if t == nil {
		return "", 80, 24
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.term, t.cols, t.rows
}

// mergedUsr maps /bin, /sbin, /lib and /lib64 into /usr, as on Ubuntu.
func mergedUsr(p string) string {
	for _, d := range []string{"/bin", "/sbin", "/lib", "/lib64"} {
		if p == d || strings.HasPrefix(p, d+"/") {
			return "/usr" + p
		}
	}
	return p
}

// captureDropped stores and reports a binary the attacker built or
// dropped in the emulated filesystem (once per content and session).
func (sh *LinuxShell) captureDropped(p string, data []byte, how string) {
	if sh.LogEvent == nil || len(data) == 0 || isSystemStub(data) || bytes.Equal(data, fakeDownloadedScript) {
		return
	}
	sum := sha256.Sum256(data)
	key := hex.EncodeToString(sum[:])
	if sh.captured == nil {
		sh.captured = map[string]bool{}
	}
	if sh.captured[key] {
		return
	}
	sh.captured[key] = true
	name := path.Base(p)
	malwareType, details := services.AnalyzePayload(name, data)
	f := map[string]interface{}{}
	for k, v := range sh.BaseFields {
		f[k] = v
	}
	f["source"] = "shell_drop"
	f["via"] = how
	f["vfs_path"] = p
	f["filename"] = name
	f["file_size"] = len(data)
	f["sha256"] = key
	f["malware_type"] = malwareType
	f["details"] = details
	if m := elfMachine(data); m != 0 {
		f["elf_machine"] = m
	}
	f["stored_path"] = storeCapturedPayload(sh.SrcIP, name, data)
	f["summary"] = fmt.Sprintf("File '%s' built in the shell by %s and %s. Type: %s", p, sh.SrcIP, how, malwareType)
	sh.LogEvent("captured_payload", f)
}

// runELF "executes" a binary: native ones run silently, others fail as
// the kernel would.
func (sh *LinuxShell) runELF(p, shown string, data []byte) ([]byte, []byte, int) {
	sh.captureDropped(p, data, "executed")
	switch elfMachine(data) {
	case elfMachineAMD64, elfMachineX86:
		return nil, nil, 0
	}
	return nil, []byte(fmt.Sprintf("-bash: %s: cannot execute binary file: Exec format error\n", shown)), 126
}

// busyboxExtraApplets exist in Ubuntu's BusyBox without being emulated as
// commands of their own.
var busyboxExtraApplets = map[string]bool{
	"ash": true, "tftp": true, "ftpget": true, "telnet": true, "nslookup": true, "ifconfig": true,
	"route": true, "netstat": true, "ping": true, "nc": true, "wget": true, "dd": true, "find": true,
	"mount": true, "reboot": true, "killall": true, "pidof": true, "sleep": true, "uname": true,
}

func busyboxApplets() []string {
	set := map[string]bool{}
	for name := range busyboxExtraApplets {
		set[name] = true
	}
	for _, name := range []string{"cat", "chmod", "cp", "cut", "date", "df", "echo", "free", "grep", "head",
		"hostname", "id", "kill", "ln", "ls", "mkdir", "mv", "ps", "rm", "sed", "sh", "sort", "tail", "tar",
		"touch", "tr", "uniq", "uptime", "wc", "whoami", "awk", "base64", "env", "printf", "pwd", "true", "false"} {
		set[name] = true
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

const busyboxBanner = "BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n"

func cmdBusybox(sh *LinuxShell, a []string, stdin []byte) shResult {
	if len(a) < 2 || a[1] == "--help" {
		var b strings.Builder
		b.WriteString(busyboxBanner)
		b.WriteString("BusyBox is copyrighted by many authors between 1998-2015.\nLicensed under GPLv2. See source distribution for detailed\ncopyright notices.\n\nUsage: busybox [function [arguments]...]\n   or: busybox --list[-full]\n   or: busybox --show SCRIPT\n   or: busybox --install [-s] [DIR]\n   or: function [arguments]...\n\n\tBusyBox is a multi-call binary that combines many common Unix\n\tutilities into a single executable.  Most people will create a\n\tlink to busybox for each function they wish to use and BusyBox\n\twill act like whatever it was invoked as.\n\nCurrently defined functions:\n\t")
		b.WriteString(strings.Join(busyboxApplets(), ", "))
		b.WriteString("\n\n")
		return shResult{out: []byte(b.String()), status: map[bool]int{true: 1, false: 0}[len(a) < 2]}
	}
	if a[1] == "--list" {
		return okOut(strings.Join(busyboxApplets(), "\n") + "\n")
	}
	applet := a[1]
	args := append([]string{applet}, a[2:]...)
	switch applet {
	case "tftp":
		return cmdTftp(sh, args, stdin)
	case "ash", "sh":
		return cmdSh(sh, args, stdin)
	}
	known := busyboxExtraApplets[applet]
	for _, n := range busyboxApplets() {
		if n == applet {
			known = true
		}
	}
	if !known {
		return fail(applet+": applet not found\n", 127)
	}
	if fn, ok := linuxCommands[applet]; ok {
		return fn(sh, args, stdin)
	}
	return shResult{}
}

// cmdTftp records a TFTP fetch (busybox tftp -g -l LOCAL -r REMOTE HOST).
// TFTP is never fetched: it is UDP to an attacker-chosen host.
func cmdTftp(sh *LinuxShell, a []string, _ []byte) shResult {
	var local, remote, host string
	get := false
	for i := 1; i < len(a); i++ {
		switch a[i] {
		case "-g":
			get = true
		case "-p":
		case "-l", "-r", "-b":
			if i+1 < len(a) {
				if a[i] == "-l" {
					local = a[i+1]
				} else if a[i] == "-r" {
					remote = a[i+1]
				}
				i++
			}
		default:
			if host == "" {
				host = a[i]
			}
		}
	}
	if host == "" || (!get && remote == "" && local == "") {
		return fail("BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n\nUsage: tftp [OPTIONS] HOST [PORT]\n", 1)
	}
	if remote == "" {
		remote = local
	}
	if local == "" {
		local = path.Base(remote)
	}
	if sh.LogEvent != nil {
		f := map[string]interface{}{}
		for k, v := range sh.BaseFields {
			f[k] = v
		}
		u := "tftp://" + host + "/" + strings.TrimPrefix(remote, "/")
		f["filename"] = path.Base(remote)
		f["download_url"] = u
		f["fetch_status"] = "not_fetched_tftp"
		f["file_size"] = 0
		f["summary"] = fmt.Sprintf("TFTP download attempt by %s: %s (not fetched)", sh.SrcIP, u)
		sh.LogEvent("captured_payload", f)
	}
	_ = sh.FS.WriteFile(sh.abs(local), nil, false, sh.User)
	return fail("tftp: timeout\n", 1)
}

func cmdEnable(_ *LinuxShell, a []string, _ []byte) shResult {
	if len(a) > 1 {
		return shResult{}
	}
	names := make([]string, 0, len(shBuiltins))
	for n := range shBuiltins {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString("enable " + n + "\n")
	}
	return okOut(b.String())
}
