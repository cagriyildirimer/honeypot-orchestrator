package tcp

import (
	"bufio"
	"bytes"
	"net"
	"testing"
	"time"
)

func TestTelnetParseStripsCommands(t *testing.T) {
	var got [][2]int
	tio := &telnetIO{charMode: true, onResize: func(c, r int) { got = append(got, [2]int{c, r}) }}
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

func TestTelnetLineModeKeepsNewlines(t *testing.T) {
	tio := &telnetIO{}
	if out := tio.parse([]byte("id\r\n"), nil); string(out) != "id\r\n" {
		t.Fatalf("got %q", out)
	}
}

func TestTelnetWriteEscapesIAC(t *testing.T) {
	var buf bytes.Buffer
	tio := &telnetIO{out: &buf}
	if n, err := tio.Write([]byte{1, tnIAC, 2}); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	if !bytes.Equal(buf.Bytes(), []byte{1, tnIAC, tnIAC, 2}) {
		t.Fatalf("got %v", buf.Bytes())
	}
}

// A real client answers the negotiation; data typed meanwhile is kept.
func TestTelnetStartCharMode(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()
	go func() {
		r := bufio.NewReader(cli)
		buf := make([]byte, 12)
		_, _ = r.Read(buf) // our WILL ECHO ... DO TTYPE
		_, _ = cli.Write([]byte{tnIAC, tnWILL, tnOptNAWS, tnIAC, tnSB, tnOptNAWS, 0, 100, 0, 30, tnIAC, tnSE, tnIAC, tnWILL, tnOptTType, 'w'})
		_, _ = r.Read(buf) // SB TTYPE SEND
		_, _ = cli.Write([]byte{tnIAC, tnSB, tnOptTType, 0, 'v', 't', '1', '0', '0', tnIAC, tnSE})
	}()
	tio := newTelnetIO(bufio.NewReader(srv), srv, srv)
	tio.startCharMode(srv, 2*time.Second)
	if tio.cols != 100 || tio.rows != 30 || tio.term != "vt100" {
		t.Fatalf("cols %d rows %d term %q", tio.cols, tio.rows, tio.term)
	}
	buf := make([]byte, 8)
	if n, _ := tio.Read(buf); string(buf[:n]) != "w" {
		t.Fatalf("pending %q", buf[:n])
	}
}
