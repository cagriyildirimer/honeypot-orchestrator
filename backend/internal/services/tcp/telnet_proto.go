package tcp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Telnet protocol (RFC 854) for the sandbox: a real bash needs character
// mode, so the server takes over echo (WILL ECHO, WILL SGA) and asks for
// the window size (NAWS, RFC 1073) and terminal type (RFC 1091), as
// telnetd does. Commands are stripped from the input, 0xFF is escaped in
// the output.

const (
	tnSE   = 240
	tnIP   = 244
	tnSB   = 250
	tnWILL = 251
	tnWONT = 252
	tnDO   = 253
	tnDONT = 254
	tnIAC  = 255

	tnOptEcho  = 1
	tnOptSGA   = 3
	tnOptTType = 24
	tnOptNAWS  = 31
)

type telnetIO struct {
	r   *bufio.Reader
	raw net.Conn  // control bytes: not part of the attacker's screen
	out io.Writer // data (recorded)
	wmu sync.Mutex

	// charMode: Enter arrives as CR LF or CR NUL and a pty wants CR.
	charMode bool
	pending  []byte

	state  int
	sb     []byte
	skipLF bool

	record     func([]byte) // records attacker data, if set
	onResize   func(cols, rows int)
	cols, rows int
	term       string
	gotNAWS    bool
	ttypeDone  bool
}

func newTelnetIO(r *bufio.Reader, raw net.Conn, out io.Writer) *telnetIO {
	return &telnetIO{r: r, raw: raw, out: out}
}

func (t *telnetIO) control(b ...byte) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	_ = t.raw.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = t.raw.Write(b)
}

// Write sends shell output, escaping IAC.
func (t *telnetIO) Write(p []byte) (int, error) {
	data := p
	if bytes.IndexByte(p, tnIAC) >= 0 {
		data = make([]byte, 0, len(p)+8)
		for _, b := range p {
			if b == tnIAC {
				data = append(data, tnIAC)
			}
			data = append(data, b)
		}
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if _, err := t.out.Write(data); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Read returns attacker data without telnet commands.
func (t *telnetIO) Read(p []byte) (int, error) {
	if len(t.pending) > 0 {
		n := copy(p, t.pending)
		t.pending = t.pending[n:]
		return n, nil
	}
	return t.readParsed(p)
}

func (t *telnetIO) readParsed(p []byte) (int, error) {
	buf := make([]byte, len(p))
	for {
		n, err := t.r.Read(buf)
		out := t.parse(buf[:n], p[:0])
		if len(out) > 0 && t.record != nil {
			t.record(out)
		}
		if len(out) > 0 || err != nil {
			return len(out), err
		}
	}
}

// parse appends the data bytes of in to out (never longer than in).
func (t *telnetIO) parse(in, out []byte) []byte {
	for _, b := range in {
		switch t.state {
		case 0:
			if b == tnIAC {
				t.state = 1
				continue
			}
			if t.skipLF && (b == '\n' || b == 0) {
				t.skipLF = false
				continue
			}
			t.skipLF = t.charMode && b == '\r'
			out = append(out, b)
		case 1:
			t.state = 0
			switch {
			case b == tnIAC:
				out = append(out, tnIAC)
			case b >= tnWILL && b <= tnDONT:
				t.state = 10 + int(b-tnWILL) // 10 WILL, 11 WONT, 12 DO, 13 DONT
			case b == tnSB:
				t.state, t.sb = 3, t.sb[:0]
			case b == tnIP && t.charMode:
				out = append(out, 0x03) // Interrupt Process is ^C
			}
		case 3:
			if b == tnIAC {
				t.state = 4
			} else if len(t.sb) < 64 {
				t.sb = append(t.sb, b)
			}
		case 4:
			switch b {
			case tnSE:
				t.state = 0
				t.subnegotiation()
			case tnIAC:
				t.state = 3
				if len(t.sb) < 64 {
					t.sb = append(t.sb, tnIAC)
				}
			default:
				t.state = 0
			}
		default: // 10..13: option byte
			t.option(byte(t.state-10)+tnWILL, b)
			t.state = 0
		}
	}
	return out
}

func (t *telnetIO) option(verb, opt byte) {
	switch verb {
	case tnWILL:
		switch opt {
		case tnOptTType:
			t.control(tnIAC, tnSB, tnOptTType, 1, tnIAC, tnSE) // SEND
		case tnOptNAWS:
		default:
			t.control(tnIAC, tnDONT, opt)
		}
	case tnWONT:
		switch opt {
		case tnOptTType:
			t.ttypeDone = true
		case tnOptNAWS:
			t.gotNAWS = true // no size coming
		}
	case tnDO:
		if opt != tnOptEcho && opt != tnOptSGA {
			t.control(tnIAC, tnWONT, opt)
		}
	}
}

func (t *telnetIO) subnegotiation() {
	if len(t.sb) == 0 {
		return
	}
	switch t.sb[0] {
	case tnOptNAWS:
		if len(t.sb) >= 5 {
			t.cols = int(t.sb[1])<<8 | int(t.sb[2])
			t.rows = int(t.sb[3])<<8 | int(t.sb[4])
			t.gotNAWS = true
			if t.onResize != nil {
				t.onResize(t.cols, t.rows)
			}
		}
	case tnOptTType:
		if len(t.sb) > 1 && t.sb[1] == 0 { // IS
			t.term = strings.ToLower(strings.TrimSpace(string(t.sb[2:])))
			t.ttypeDone = true
		}
	}
}

// startCharMode switches the client to character mode and waits briefly for
// its window size and terminal type. Data typed meanwhile is kept.
func (t *telnetIO) startCharMode(conn net.Conn, wait time.Duration) {
	t.control(tnIAC, tnWILL, tnOptEcho, tnIAC, tnWILL, tnOptSGA, tnIAC, tnDO, tnOptNAWS, tnIAC, tnDO, tnOptTType)
	t.charMode = true
	deadline := time.Now().Add(wait)
	buf := make([]byte, 512)
	for !(t.gotNAWS && t.ttypeDone) && time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, err := t.readParsed(buf)
		t.pending = append(t.pending, buf[:n]...)
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
}

// stopCharMode returns the client to line mode with local echo (used when
// no sandbox could be opened and the emulated shell takes over).
func (t *telnetIO) stopCharMode() {
	t.control(tnIAC, tnWONT, tnOptEcho, tnIAC, tnWONT, tnOptSGA)
	t.charMode = false
	t.skipLF = false
}
