package tcp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type byteAtATimeReader struct{ r io.Reader }

func (r byteAtATimeReader) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return r.r.Read(p)
}

func TestReadLDAPMessageHandlesFragmentedStream(t *testing.T) {
	want := []byte{0x30, 0x05, 0x02, 0x01, 0x01, 0x42, 0x00}
	got, err := readLDAPMessage(byteAtATimeReader{r: bytes.NewReader(want)})
	if err != nil {
		t.Fatalf("readLDAPMessage: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("message = %x, want %x", got, want)
	}
}

func TestReadLDAPMessageRejectsOversizeBeforeBody(t *testing.T) {
	// Long-form length 4097, with no body: the size error must win over EOF.
	_, err := readLDAPMessage(bytes.NewReader([]byte{0x30, 0x82, 0x10, 0x01}))
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("error = %v, want size-limit error", err)
	}
}

func TestReadHTTPHeadLimits(t *testing.T) {
	longLine := "GET /" + strings.Repeat("x", httpMaxLineLen) + " HTTP/1.1\r\n\r\n"
	_, _, err := readHTTPHead(bufio.NewReader(strings.NewReader(longLine)))
	if !errors.Is(err, errHTTPHeaderTooLarge) {
		t.Fatalf("error = %v, want errHTTPHeaderTooLarge", err)
	}

	var request strings.Builder
	request.WriteString("GET / HTTP/1.1\r\n")
	for i := 0; i <= httpMaxHeaders; i++ {
		request.WriteString("X: y\r\n")
	}
	request.WriteString("\r\n")
	_, _, err = readHTTPHead(bufio.NewReader(strings.NewReader(request.String())))
	if !errors.Is(err, errHTTPHeaderTooLarge) {
		t.Fatalf("header-count error = %v, want errHTTPHeaderTooLarge", err)
	}
}

func TestParsersRejectTruncatedOffsets(t *testing.T) {
	if got := extractSessionSetupSecurityBlob(make([]byte, 79)); got != nil {
		t.Fatalf("truncated SMB2 security blob = %x, want nil", got)
	}
	if got := parseSmb1SessionSetupIdentity(make([]byte, 32)); got != (smb1SessionSetupIdentity{}) {
		t.Fatalf("truncated SMB1 identity = %#v, want empty", got)
	}
	if _, _, _, _, err := readTLV([]byte{0x04, 0x84, 0xff}, 0); err == nil {
		t.Fatal("truncated BER long length accepted")
	}
}
