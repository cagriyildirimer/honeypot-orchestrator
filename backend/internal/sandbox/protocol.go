// Package sandbox runs high-interaction sessions in disposable containers.
//
// The decoy node never touches Docker. It connects to the broker (a
// separate container that holds the Docker socket and faces no attacker)
// over a private network, sends one JSON Request line and then exchanges
// length-prefixed frames. The broker creates a container with no network,
// no capabilities and tight limits, bridges a shell into it, and after the
// session reports what changed on disk and returns new files for analysis.
// The container is always deleted afterwards.
package sandbox

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
)

// Frame types. Client to broker: data, resize, eof. Broker to client:
// status, stdout, stderr, exit, fs report, captured file.
const (
	FrameData     byte = 'D'
	FrameResize   byte = 'R'
	FrameEOF      byte = 'C'
	FrameStatus   byte = 'S'
	FrameStdout   byte = 'O'
	FrameStderr   byte = 'E'
	FrameExit     byte = 'Q'
	FrameFSReport byte = 'F'
	FrameFile     byte = 'P'
)

const (
	// maxFrame bounds every frame except captured files.
	maxFrame = 64 * 1024
	// MaxCapturedFile bounds one returned file; larger files are listed
	// in the report but not transferred.
	MaxCapturedFile = 2 * 1024 * 1024
	maxFileFrame    = MaxCapturedFile + 1024
	maxRequestLine  = 256 * 1024
)

// File is a file placed in the sandbox before the session starts (the bait
// the attacker already saw, so both shells tell the same story).
type File struct {
	Path    string `json:"path"`
	Mode    uint32 `json:"mode"`
	Owner   string `json:"owner"`
	Content []byte `json:"content"`
}

// Request opens a sandbox session.
type Request struct {
	Token     string `json:"token"`
	SessionID string `json:"session_id"`
	SrcIP     string `json:"src_ip"`
	User      string `json:"user"`
	Hostname  string `json:"hostname"`
	Term      string `json:"term"`
	Cols      int    `json:"cols"`
	Rows      int    `json:"rows"`
	TTY       bool   `json:"tty"`
	// Command is set for a non-interactive exec request.
	Command string `json:"command,omitempty"`
	Files   []File `json:"files,omitempty"`
}

// Status is the broker's first frame.
type Status struct {
	OK        bool   `json:"ok"`
	Reason    string `json:"reason,omitempty"`
	Container string `json:"container,omitempty"`
}

// Exit is sent when the shell or command ends.
type Exit struct {
	Code   int    `json:"code"`
	Reason string `json:"reason,omitempty"` // idle, max_duration, disk_limit...
}

// Change is one filesystem change (docker diff).
type Change struct {
	Path string `json:"path"`
	Kind string `json:"kind"` // modified, added, deleted
}

// FSReport lists what the attacker changed in the container.
type FSReport struct {
	Changes   []Change `json:"changes"`
	Truncated bool     `json:"truncated,omitempty"`
	// Skipped lists new files that were too big or too many to return.
	Skipped []string `json:"skipped,omitempty"`
}

// Users that exist in the sandbox image, with their numeric ids. Must match
// sandbox/Dockerfile and the emulated persona's /etc/passwd.
var Users = map[string][2]int{
	"root":       {0, 0},
	"www-data":   {33, 33},
	"svc_backup": {998, 998},
	"ubuntu":     {1000, 1000},
	"deploy":     {1001, 1001},
	"dbadmin":    {1002, 1002},
}

// Home returns a sandbox user's home directory.
func Home(user string) string {
	switch user {
	case "root":
		return "/root"
	case "svc_backup":
		return "/var/backups"
	case "www-data":
		return "/var/www"
	}
	return "/home/" + user
}

var (
	hostnameRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	sessionIDRe = regexp.MustCompile(`^[a-f0-9]{1,40}$`)
)

// Validate checks a request before anything is created. The broker trusts
// nothing the decoy sends: a compromised decoy may craft any request.
func (r *Request) Validate() error {
	if _, ok := Users[r.User]; !ok || r.User == "www-data" {
		return fmt.Errorf("user %q not available in the sandbox", r.User)
	}
	if !hostnameRe.MatchString(r.Hostname) {
		return fmt.Errorf("invalid hostname")
	}
	if r.SessionID != "" && !sessionIDRe.MatchString(r.SessionID) {
		return fmt.Errorf("invalid session id")
	}
	if len(r.SrcIP) > 64 || len(r.Term) > 64 {
		return fmt.Errorf("field too long")
	}
	for _, c := range r.Term {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return fmt.Errorf("invalid term")
		}
	}
	if len(r.Command) > 8192 || strings.ContainsRune(r.Command, 0) {
		return fmt.Errorf("invalid command")
	}
	if !r.TTY && r.Command == "" {
		return fmt.Errorf("exec without command")
	}
	if len(r.Files) > 16 {
		return fmt.Errorf("too many files")
	}
	for _, f := range r.Files {
		if len(f.Content) > 64*1024 || f.Mode > 0o777 {
			return fmt.Errorf("invalid file %q", f.Path)
		}
		if _, ok := Users[f.Owner]; !ok {
			return fmt.Errorf("invalid owner for %q", f.Path)
		}
		if !path.IsAbs(f.Path) || path.Clean(f.Path) != f.Path || f.Path == "/" || len(f.Path) > 255 {
			return fmt.Errorf("invalid path %q", f.Path)
		}
	}
	return nil
}

// Clamp keeps the terminal size sane.
func Clamp(v, lo, hi, def int) int {
	if v == 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// WriteFrame writes one frame.
func WriteFrame(w io.Writer, t byte, p []byte) error {
	var h [5]byte
	h[0] = t
	binary.BigEndian.PutUint32(h[1:], uint32(len(p)))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	if len(p) == 0 {
		return nil
	}
	_, err := w.Write(p)
	return err
}

var errFrameTooBig = errors.New("frame too big")

// ReadFrame reads one frame. Captured-file frames may be larger than the
// other frames.
func ReadFrame(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	limit := uint32(maxFrame)
	if h[0] == FrameFile {
		limit = maxFileFrame
	}
	if n > limit {
		return 0, nil, errFrameTooBig
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	return h[0], p, nil
}

// EncodeFile packs a captured file: 2-byte path length, path, content.
func EncodeFile(p string, data []byte) []byte {
	if len(p) > 1024 {
		p = p[:1024]
	}
	out := make([]byte, 2+len(p)+len(data))
	binary.BigEndian.PutUint16(out, uint16(len(p)))
	copy(out[2:], p)
	copy(out[2+len(p):], data)
	return out
}

// DecodeFile unpacks EncodeFile.
func DecodeFile(b []byte) (string, []byte, error) {
	if len(b) < 2 {
		return "", nil, errors.New("short file frame")
	}
	n := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+n {
		return "", nil, errors.New("short file frame")
	}
	return string(b[2 : 2+n]), b[2+n:], nil
}

// EncodeResize packs a terminal size.
func EncodeResize(cols, rows int) []byte {
	var b [4]byte
	binary.BigEndian.PutUint16(b[:], uint16(Clamp(cols, 10, 1000, 80)))
	binary.BigEndian.PutUint16(b[2:], uint16(Clamp(rows, 5, 500, 24)))
	return b[:]
}

// DecodeResize unpacks EncodeResize.
func DecodeResize(b []byte) (int, int, bool) {
	if len(b) != 4 {
		return 0, 0, false
	}
	return int(binary.BigEndian.Uint16(b)), int(binary.BigEndian.Uint16(b[2:])), true
}
