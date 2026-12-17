//go:build linux

package system

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// DecoyCapabilities are what the decoy node keeps after dropping root:
// NET_ADMIN for iptables (firewall, blacklist, fingerprint mangle rules)
// and NET_BIND_SERVICE for decoy ports below 1024.
var DecoyCapabilities = []uintptr{unix.CAP_NET_ADMIN, unix.CAP_NET_BIND_SERVICE}

// FirewallCapabilities is what the decoy pod's firewall guard keeps.
var FirewallCapabilities = []uintptr{unix.CAP_NET_ADMIN}

// BindOnlyCapabilities is what decoys keep when the firewall is external.
var BindOnlyCapabilities = []uintptr{unix.CAP_NET_BIND_SERVICE}

// CapNames names capabilities for logs.
func CapNames(caps []uintptr) string {
	names := map[uintptr]string{unix.CAP_NET_ADMIN: "NET_ADMIN", unix.CAP_NET_BIND_SERVICE: "NET_BIND_SERVICE"}
	out := make([]string, 0, len(caps))
	for _, c := range caps {
		if n, ok := names[c]; ok {
			out = append(out, n)
		} else {
			out = append(out, fmt.Sprintf("cap%d", c))
		}
	}
	if len(out) == 0 {
		return "no capabilities"
	}
	return strings.Join(out, ", ")
}

// ParseUser parses "uid:gid" (numeric).
func ParseUser(spec string) (uid, gid int, err error) {
	parts := strings.SplitN(strings.TrimSpace(spec), ":", 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("want uid:gid, got %q", spec)
	}
	if uid, err = strconv.Atoi(parts[0]); err != nil || uid <= 0 {
		return 0, 0, fmt.Errorf("invalid uid in %q", spec)
	}
	if gid, err = strconv.Atoi(parts[1]); err != nil || gid <= 0 {
		return 0, 0, fmt.Errorf("invalid gid in %q", spec)
	}
	return uid, gid, nil
}

// ChownTree gives uid:gid ownership of dirs (recursively, bounded) so the
// unprivileged process can keep writing to volumes created by older,
// root-running versions. Call before DropPrivileges.
func ChownTree(uid, gid int, dirs ...string) {
	for _, d := range dirs {
		if d == "" {
			continue
		}
		_ = os.MkdirAll(d, 0750)
		n := 0
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil || n > 100000 {
				return filepath.SkipDir
			}
			n++
			if e.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			_ = os.Lchown(p, uid, gid)
			return nil
		})
	}
}

// DropPrivileges switches every thread of the process from root to uid:gid,
// keeping only caps (as effective, permitted, inheritable and ambient, so
// that child processes such as iptables inherit them). It is a no-op when
// not running as root. The capability bounding set is left alone; with
// no-new-privileges set on the container nothing can regain a dropped
// capability.
func DropPrivileges(uid, gid int, caps []uintptr) error {
	if os.Geteuid() != 0 {
		return nil
	}
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_SET_KEEPCAPS, 1, 0); e != 0 {
		return fmt.Errorf("prctl(KEEPCAPS): %w", e)
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid: %w", err)
	}

	var mask uint64
	for _, c := range caps {
		mask |= 1 << c
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{
		{Effective: uint32(mask), Permitted: uint32(mask), Inheritable: uint32(mask)},
		{Effective: uint32(mask >> 32), Permitted: uint32(mask >> 32), Inheritable: uint32(mask >> 32)},
	}
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_CAPSET,
		uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return fmt.Errorf("capset: %w", e)
	}
	for _, c := range caps {
		if _, _, e := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_RAISE, c, 0, 0, 0); e != 0 {
			return fmt.Errorf("ambient cap %d: %w", c, e)
		}
	}
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_SET_KEEPCAPS, 0, 0); e != 0 {
		return fmt.Errorf("prctl(KEEPCAPS=0): %w", e)
	}
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return fmt.Errorf("still root after setuid")
	}
	return nil
}
