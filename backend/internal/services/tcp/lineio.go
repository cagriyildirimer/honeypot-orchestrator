package tcp

import (
	"bufio"
	"errors"
	"net"
	"sync"
	"time"
)

// maxLineLen bounds a single command line for the interactive decoys
// (SSH/Telnet/FTP). Longer lines are truncated; the rest is discarded up to
// the next newline so memory stays bounded (D-13, D-19, M-05).
const maxLineLen = 4096

// maxDiscardLen bounds how much of an over-long line is skipped while
// looking for its newline before the connection is given up on.
const maxDiscardLen = 64 * 1024

var errLineTooLong = errors.New("line exceeds maximum length")

// readLimitedLine reads up to and including '\n' and returns at most max
// bytes of it (newline included when it fits). It never buffers more than
// max bytes. If the line is longer than max, the excess is discarded until
// the newline; if no newline shows up within maxDiscardLen bytes,
// errLineTooLong is returned. Any read error is returned with the partial
// data, like bufio.Reader.ReadString.
func readLimitedLine(r *bufio.Reader, max int) (string, error) {
	var buf []byte
	discarded := 0
	for {
		chunk, err := r.ReadSlice('\n')
		if room := max - len(buf); room > 0 {
			take := len(chunk)
			if take > room {
				take = room
			}
			buf = append(buf, chunk[:take]...)
			discarded += len(chunk) - take
		} else {
			discarded += len(chunk)
		}
		switch {
		case err == nil:
			return string(buf), nil
		case errors.Is(err, bufio.ErrBufferFull):
			if discarded > maxDiscardLen {
				return string(buf), errLineTooLong
			}
			continue
		default:
			return string(buf), err
		}
	}
}

// deadlineConn applies an idle timeout to every Read and Write and never
// lets a deadline go past an absolute limit. It is used for SSH, where the
// x/crypto/ssh library owns the read loop: the absolute limit is first the
// handshake deadline, then the maximum session length.
type deadlineConn struct {
	net.Conn
	idle time.Duration

	mu       sync.Mutex
	absolute time.Time
}

func newDeadlineConn(c net.Conn, idle time.Duration, absolute time.Time) *deadlineConn {
	return &deadlineConn{Conn: c, idle: idle, absolute: absolute}
}

func (c *deadlineConn) setAbsolute(t time.Time) {
	c.mu.Lock()
	c.absolute = t
	c.mu.Unlock()
}

func (c *deadlineConn) next() time.Time {
	d := time.Now().Add(c.idle)
	c.mu.Lock()
	abs := c.absolute
	c.mu.Unlock()
	if !abs.IsZero() && abs.Before(d) {
		return abs
	}
	return d
}

func (c *deadlineConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(c.next())
	return c.Conn.Read(p)
}

func (c *deadlineConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(c.next())
	return c.Conn.Write(p)
}
