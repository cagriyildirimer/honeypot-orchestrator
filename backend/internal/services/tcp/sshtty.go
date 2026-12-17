package tcp

import (
	"net"
	"strings"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"honeypot-orchestrator/backend/internal/services"
)

// recordedChannel tees an SSH channel into a TTY recording.
type recordedChannel struct {
	ssh.Channel
	rec *services.TTYRecorder
}

func (c *recordedChannel) Read(p []byte) (int, error) {
	n, err := c.Channel.Read(p)
	if n > 0 {
		c.rec.Input(p[:n])
	}
	return n, err
}

func (c *recordedChannel) Write(p []byte) (int, error) {
	n, err := c.Channel.Write(p)
	if n > 0 {
		c.rec.Output(p[:n])
	}
	return n, err
}

// RFC 4254 6.2 pty-req and 6.7 window-change payloads.
type sshPtyRequest struct {
	Term     string
	Columns  uint32
	Rows     uint32
	WidthPx  uint32
	HeightPx uint32
	Modes    string
}

type sshWindowChange struct {
	Columns  uint32
	Rows     uint32
	WidthPx  uint32
	HeightPx uint32
}

func parsePtyRequest(payload []byte) (sshPtyRequest, error) {
	var r sshPtyRequest
	err := ssh.Unmarshal(payload, &r)
	return r, err
}

func parseWindowChange(payload []byte) (sshWindowChange, error) {
	var r sshWindowChange
	err := ssh.Unmarshal(payload, &r)
	return r, err
}

// parseExecCommand extracts the command of an "exec" request (RFC 4254 6.5),
// bounded and stripped of control characters.
func parseExecCommand(payload []byte) string {
	var r struct{ Command string }
	if err := ssh.Unmarshal(payload, &r); err != nil {
		return ""
	}
	if len(r.Command) > maxLineLen {
		r.Command = r.Command[:maxLineLen]
	}
	// Keep the line structure of multi-line scripts readable.
	return sanitizeSSHField(strings.ReplaceAll(strings.ReplaceAll(r.Command, "\r\n", "; "), "\n", "; "))
}

// recordedConn tees a raw connection (telnet) into a TTY recording.
type recordedConn struct {
	net.Conn
	rec *services.TTYRecorder
	// skipInput: a protocol layer above records the input itself (telnet
	// in character mode records data without its commands).
	skipInput atomic.Bool
}

func (c *recordedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.skipInput.Load() {
		c.rec.Input(p[:n])
	}
	return n, err
}

func (c *recordedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.rec.Output(p[:n])
	}
	return n, err
}
