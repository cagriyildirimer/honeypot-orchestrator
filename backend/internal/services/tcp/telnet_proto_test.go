package tcp

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type nopConn struct{ net.Conn }

func (nopConn) Write(p []byte) (int, error)      { return len(p), nil }
func (nopConn) SetWriteDeadline(time.Time) error { return nil }
func (nopConn) SetReadDeadline(time.Time) error  { return nil }

func TestTelnetParseStripsCommands(t *testing.T) {
	var got [][2]int
	tio := &telnetIO{raw: nopConn{}, flavor: linuxTelnetd, onResize: func(c, r int) { got = append(got, [2]int{c, r}) }}
	in := []byte{'l', 's', tnIAC, tnDO, tnOptEcho, '\r', 0, 'a', tnIAC, tnIAC, 'b', '\r', '\n',
		tnIAC, tnSB, tnOptNAWS, 0, 120, 0, 40, tnIAC, tnSE,
		tnIAC, tnSB, tnOptTType, 0, 'X', 'T', 'E', 'R', 'M', tnIAC, tnSE, tnIAC, tnIP}
	// Feed byte by byte: commands split across reads must still parse.
	var out []byte
	for _, b := range in {
		out = tio.parse([]byte{b}, out)
	}
	want := []byte{'l', 's', '\r', 'a', tnIAC, 'b', '\r', 0x03}
	if !bytes.Equal(out, want) {
		t.Fatalf("got %v want %v", out, want)
	}
	if len(got) != 1 || got[0] != [2]int{120, 40} || tio.term != "xterm" || !tio.ttypeDone {
		t.Fatalf("resize %v term %q", got, tio.term)
	}
}

func TestTelnetWriteEscapesIAC(t *testing.T) {
	var buf bytes.Buffer
	tio := &telnetIO{raw: nopConn{}, out: &buf}
	if n, err := tio.Write([]byte{1, tnIAC, 2}); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	if !bytes.Equal(buf.Bytes(), []byte{1, tnIAC, tnIAC, 2}) {
		t.Fatalf("got %v", buf.Bytes())
	}
}

// A full client answers the negotiation; data typed meanwhile is kept.
func TestTelnetNegotiateFullClient(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()
	go func() {
		r := bufio.NewReader(cli)
		buf := make([]byte, len(linuxTelnetd.first))
		_, _ = io.ReadFull(r, buf)
		_, _ = cli.Write([]byte{tnIAC, tnWILL, tnOptTType, tnIAC, tnWONT, tnOptTSpeed, tnIAC, tnWONT, tnOptXDispLoc, tnIAC, tnWONT, tnOptNewEnv})
		sb := make([]byte, 6)
		_, _ = io.ReadFull(r, sb) // SB TTYPE SEND
		_, _ = cli.Write([]byte{tnIAC, tnSB, tnOptTType, 0, 'v', 't', '1', '0', '0', tnIAC, tnSE})
		second := make([]byte, len(linuxTelnetd.second))
		_, _ = io.ReadFull(r, second)
		_, _ = cli.Write([]byte{tnIAC, tnDO, tnOptSGA, tnIAC, tnWONT, tnOptEcho, tnIAC, tnWILL, tnOptNAWS,
			tnIAC, tnSB, tnOptNAWS, 0, 100, 0, 30, tnIAC, tnSE, tnIAC, tnWONT, tnOptLFlow, tnIAC, tnDO, tnOptStatus, tnIAC, tnDO, tnOptEcho, 'w'})
		_, _ = io.Copy(io.Discard, r)
	}()
	tio := newTelnetIO(bufio.NewReader(srv), srv, srv)
	start := time.Now()
	tio.negotiate(srv, linuxTelnetd)
	if tio.cols != 100 || tio.rows != 30 || tio.term != "vt100" {
		t.Fatalf("cols %d rows %d term %q", tio.cols, tio.rows, tio.term)
	}
	if time.Since(start) > 900*time.Millisecond {
		t.Fatalf("waited %s for a client that answered everything", time.Since(start))
	}
	buf := make([]byte, 8)
	if n, _ := tio.Read(buf); string(buf[:n]) != "w" {
		t.Fatalf("pending %q", buf[:n])
	}
}

// Mirai turns every DO into WONT and every WILL into DO, except NAWS.
func TestTelnetNegotiateMiraiStyle(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()
	var sentBack bytes.Buffer
	go func() {
		r := bufio.NewReader(cli)
		for {
			b, err := r.ReadByte()
			if err != nil {
				return
			}
			if b != tnIAC {
				continue
			}
			verb, _ := r.ReadByte()
			opt, _ := r.ReadByte()
			var reply []byte
			switch {
			case verb == tnDO && opt == tnOptNAWS:
				reply = []byte{tnIAC, tnWILL, tnOptNAWS, tnIAC, tnSB, tnOptNAWS, 0, 80, 0, 24, tnIAC, tnSE}
			case verb == tnDO:
				reply = []byte{tnIAC, tnWONT, opt}
			case verb == tnWILL:
				reply = []byte{tnIAC, tnDO, opt}
			default:
				continue
			}
			_, _ = cli.Write(reply)
		}
	}()
	tio := newTelnetIO(bufio.NewReader(srv), &recConn{Conn: srv, w: &sentBack}, srv)
	tio.negotiate(srv, linuxTelnetd)
	if tio.cols != 80 || tio.rows != 24 || tio.term != "" {
		t.Fatalf("cols %d rows %d term %q", tio.cols, tio.rows, tio.term)
	}
	// No reply to a reply: the server sent only its two batches.
	if want := len(linuxTelnetd.first) + len(linuxTelnetd.second); sentBack.Len() != want {
		t.Fatalf("server sent %d control bytes, want %d", sentBack.Len(), want)
	}
	if s := telnetClientSummary(tio); !strings.Contains(s, "typical of bots") {
		t.Fatal(s)
	}
}

type recConn struct {
	net.Conn
	w *bytes.Buffer
}

func (c *recConn) Write(p []byte) (int, error) {
	c.w.Write(p)
	return c.Conn.Write(p)
}

func TestTelnetLineDiscipline(t *testing.T) {
	var out bytes.Buffer
	tio := &telnetIO{raw: nopConn{}, out: &out, r: bufio.NewReader(strings.NewReader("roox\x7ft\r\nsecret\r\x00ab\x1b[Ac\x15ls\x03"))}
	term := &telnetTerm{tio: tio, br: bufio.NewReader(tio), conn: nopConn{}}
	if l, err := term.readLine(true, 64, time.Second); l != "root" || err != nil {
		t.Fatalf("%q %v", l, err)
	}
	if l, _ := term.readLine(false, 64, time.Second); l != "secret" {
		t.Fatalf("%q", l)
	}
	if strings.Contains(out.String(), "secret") {
		t.Fatal("password echoed")
	}
	if _, err := term.readLine(true, 64, time.Second); err != errTelnetInterrupt {
		t.Fatal(err)
	}
	if want := "roox\b \bt\r\n\r\nabc\b \b\b \b\b \bls^C\r\n"; out.String() != want {
		t.Fatalf("echo %q want %q", out.String(), want)
	}
}
