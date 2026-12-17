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
	"unicode/utf8"
)

// Telnet protocol (RFC 854) as a real telnetd speaks it. A server that
// sends no option negotiation at all is a well-known honeypot tell, and
// bots such as Mirai answer the negotiation before they look for the login
// prompt. The session runs in character mode with server-side echo, like
// telnetd on a pty: the line discipline (echo, backspace, ^C, ^U) is ours.

const (
	tnSE   = 240
	tnIP   = 244
	tnSB   = 250
	tnWILL = 251
	tnWONT = 252
	tnDO   = 253
	tnDONT = 254
	tnIAC  = 255

	tnOptBinary   = 0
	tnOptEcho     = 1
	tnOptSGA      = 3
	tnOptStatus   = 5
	tnOptTType    = 24
	tnOptNAWS     = 31
	tnOptTSpeed   = 32
	tnOptLFlow    = 33
	tnOptXDispLoc = 35
	tnOptAuth     = 37
	tnOptNewEnv   = 39
)

// telnetFlavor is the negotiation of one telnet server implementation.
type telnetFlavor struct {
	// first is sent on connect and answered before the second batch.
	first, second []byte
	// we offer (WILL) these; a client DO for them needs no reply.
	offer map[byte]bool
	// we ask (DO) for these; a client WILL for them needs no DONT.
	ask map[byte]bool
}

func opts(b ...byte) map[byte]bool {
	m := make(map[byte]bool, len(b))
	for _, o := range b {
		m[o] = true
	}
	return m
}

// linuxTelnetd is what Linux telnetd (netkit/inetutils, as on Ubuntu) sends.
var linuxTelnetd = telnetFlavor{
	first: []byte{tnIAC, tnDO, tnOptTType, tnIAC, tnDO, tnOptTSpeed, tnIAC, tnDO, tnOptXDispLoc, tnIAC, tnDO, tnOptNewEnv},
	second: []byte{tnIAC, tnWILL, tnOptSGA, tnIAC, tnDO, tnOptEcho, tnIAC, tnDO, tnOptNAWS, tnIAC, tnWILL, tnOptStatus,
		tnIAC, tnDO, tnOptLFlow, tnIAC, tnWILL, tnOptEcho},
	offer: opts(tnOptSGA, tnOptStatus, tnOptEcho),
	ask:   opts(tnOptTType, tnOptTSpeed, tnOptXDispLoc, tnOptNewEnv, tnOptEcho, tnOptNAWS, tnOptLFlow),
}

// windowsTelnetd is the Windows Telnet Server (tlntsvr).
var windowsTelnetd = telnetFlavor{
	first: []byte{tnIAC, tnDO, tnOptAuth, tnIAC, tnWILL, tnOptEcho, tnIAC, tnWILL, tnOptSGA, tnIAC, tnDO, tnOptNewEnv,
		tnIAC, tnDO, tnOptNAWS, tnIAC, tnDO, tnOptBinary, tnIAC, tnWILL, tnOptBinary},
	offer: opts(tnOptEcho, tnOptSGA, tnOptBinary),
	ask:   opts(tnOptAuth, tnOptNewEnv, tnOptNAWS, tnOptBinary),
}

type telnetIO struct {
	r   *bufio.Reader
	raw net.Conn  // control bytes: not part of the attacker's screen
	out io.Writer // data (recorded)
	wmu sync.Mutex

	flavor  telnetFlavor
	pending []byte

	state  int
	sb     []byte
	skipLF bool

	record     func([]byte) // records attacker data, if set
	onResize   func(cols, rows int)
	cols, rows int
	term       string
	answered   map[byte]bool // options the client answered
	ttypeDone  bool
}

func newTelnetIO(r *bufio.Reader, raw net.Conn, out io.Writer) *telnetIO {
	return &telnetIO{r: r, raw: raw, out: out, flavor: linuxTelnetd, answered: map[byte]bool{}}
}

func (t *telnetIO) control(b ...byte) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	_ = t.raw.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = t.raw.Write(b)
}

// Write sends terminal output, escaping IAC.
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
	_ = t.raw.SetWriteDeadline(time.Now().Add(10 * time.Second))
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

// parse appends the data bytes of in to out (never longer than in). Enter
// arrives as CR LF or CR NUL; the terminal wants one CR.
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
			t.skipLF = b == '\r'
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
			case b == tnIP:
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

// option answers the client. Replies to our own requests are taken
// silently, so negotiation never loops.
func (t *telnetIO) option(verb, opt byte) {
	if t.answered == nil {
		t.answered = map[byte]bool{}
	}
	t.answered[opt] = true
	switch verb {
	case tnWILL:
		if !t.flavor.ask[opt] {
			t.control(tnIAC, tnDONT, opt)
			return
		}
		switch opt {
		case tnOptTType, tnOptTSpeed, tnOptXDispLoc, tnOptNewEnv:
			t.control(tnIAC, tnSB, opt, 1, tnIAC, tnSE) // SEND
		}
	case tnWONT:
		if opt == tnOptTType {
			t.ttypeDone = true
		}
	case tnDO:
		if !t.flavor.offer[opt] {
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

// collect reads (keeping data for later) until done() or the deadline.
func (t *telnetIO) collect(conn net.Conn, wait time.Duration, done func() bool) {
	deadline := time.Now().Add(wait)
	buf := make([]byte, 512)
	for !done() && time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, err := t.readParsed(buf)
		t.pending = append(t.pending, buf[:n]...)
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
}

// negotiate runs the server's opening negotiation, waiting briefly for the
// client's answers (terminal type, window size) as telnetd does. A client
// that does not speak telnet (a raw socket) costs about a second.
func (t *telnetIO) negotiate(conn net.Conn, flavor telnetFlavor) {
	t.flavor = flavor
	answeredAll := func(b []byte) func() bool {
		return func() bool {
			for i := 0; i+2 < len(b); i += 3 {
				if b[i+1] == tnDO && !t.answered[b[i+2]] {
					return false
				}
			}
			if t.answered[tnOptTType] && t.flavor.ask[tnOptTType] && !t.ttypeDone {
				return false
			}
			return true
		}
	}
	t.control(flavor.first...)
	t.collect(conn, time.Second, answeredAll(flavor.first))
	if len(flavor.second) == 0 {
		return
	}
	t.control(flavor.second...)
	wait := 600 * time.Millisecond
	if len(t.answered) == 0 {
		wait = 200 * time.Millisecond // not a telnet client
	}
	t.collect(conn, wait, answeredAll(flavor.second))
}

// telnetTerm is the line discipline of the emulated session.
type telnetTerm struct {
	tio  *telnetIO
	br   *bufio.Reader // data from tio; the sandbox reads from it too
	conn net.Conn
	win  *termInfo
}

func newTelnetTerm(tio *telnetIO, conn net.Conn) *telnetTerm {
	return &telnetTerm{tio: tio, br: bufio.NewReaderSize(tio, 4096), conn: conn}
}

func (tt *telnetTerm) write(b []byte) { _, _ = tt.tio.Write(b) }

var errTelnetInterrupt = errors.New("interrupted")

// readLine reads one line as a terminal in canonical mode would: echo (if
// on), backspace, ^U, ^C, ^D on an empty line, escape sequences ignored.
func (tt *telnetTerm) readLine(echo bool, max int, timeout time.Duration) (string, error) {
	_ = tt.conn.SetReadDeadline(time.Now().Add(timeout))
	defer tt.conn.SetReadDeadline(time.Time{})
	var line []byte
	esc := 0
	for {
		b, err := tt.br.ReadByte()
		if err != nil {
			return string(line), err
		}
		if esc > 0 {
			if esc == 1 && (b == '[' || b == 'O') {
				esc = 2
			} else if esc == 1 || (b >= 0x40 && b <= 0x7e) {
				esc = 0
			}
			continue
		}
		switch {
		case b == '\r' || b == '\n':
			tt.write([]byte("\r\n"))
			return string(line), nil
		case b == 0x7f || b == 0x08:
			if len(line) > 0 {
				_, size := utf8.DecodeLastRune(line)
				line = line[:len(line)-size]
				if echo {
					tt.write([]byte("\b \b"))
				}
			}
		case b == 0x15: // ^U
			if echo {
				tt.write(bytes.Repeat([]byte("\b \b"), utf8.RuneCount(line)))
			}
			line = line[:0]
		case b == 0x03: // ^C
			if echo {
				tt.write([]byte("^C\r\n"))
			}
			return "", errTelnetInterrupt
		case b == 0x04: // ^D
			if len(line) == 0 {
				return "", io.EOF
			}
		case b == 0x1b:
			esc = 1
		case b < 0x20:
			// other control keys: ignored, as tab without completion
		default:
			if len(line) < max {
				line = append(line, b)
				if echo {
					tt.write([]byte{b})
				}
			}
		}
	}
}
