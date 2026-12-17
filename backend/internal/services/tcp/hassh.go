package tcp

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"net"
	"strings"
	"sync"
)

// sshCaptureLimit bounds how many inbound bytes are kept to parse the client
// identification line and its first (cleartext) KEXINIT packet.
const sshCaptureLimit = 16 * 1024

// captureConn records the first bytes the client sends.
type captureConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

func newCaptureConn(c net.Conn) *captureConn {
	return &captureConn{Conn: c}
}

func (c *captureConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if room := sshCaptureLimit - len(c.buf); room > 0 {
			if n < room {
				room = n
			}
			c.buf = append(c.buf, p[:room]...)
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *captureConn) captured() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf...)
}

// sshClientFingerprint is what the client revealed before authentication.
type sshClientFingerprint struct {
	ClientVersion string
	// HASSH is md5("kex;ciphers;macs;compression") of the client-to-server
	// algorithm lists (https://github.com/salesforce/hassh). It identifies
	// the client implementation (OpenSSH version, Go library, paramiko,
	// libssh, ...) independently of the source IP.
	HASSH           string
	HASSHAlgorithms string
}

const sshMsgKexInit = 20

// parseSSHClientHello extracts the identification string and the HASSH from
// the first bytes a client sent. ok is false when the KEXINIT packet is
// missing or malformed; ClientVersion may still be set.
func parseSSHClientHello(data []byte) (fp sshClientFingerprint, ok bool) {
	// RFC 4253 4.2: the client's first line is "SSH-protoversion-...\r\n".
	idx := bytes.Index(data, []byte("SSH-"))
	if idx < 0 {
		return fp, false
	}
	data = data[idx:]
	eol := bytes.IndexByte(data, '\n')
	if eol < 0 || eol > 255 {
		return fp, false
	}
	fp.ClientVersion = sanitizeSSHField(strings.TrimRight(string(data[:eol]), "\r"))
	data = data[eol+1:]

	// Binary packet: uint32 packet_length, byte padding_length, payload.
	if len(data) < 6 {
		return fp, false
	}
	pktLen := binary.BigEndian.Uint32(data[:4])
	padLen := uint32(data[4])
	if pktLen < padLen+2 || pktLen > 35000 || uint32(len(data)-4) < pktLen {
		return fp, false
	}
	payload := data[5 : 4+pktLen-padLen]
	if len(payload) < 17 || payload[0] != sshMsgKexInit {
		return fp, false
	}
	rest := payload[17:] // message number + 16-byte cookie

	// Name lists in order: kex, host key, enc c2s, enc s2c, mac c2s,
	// mac s2c, comp c2s, comp s2c.
	var lists [8]string
	for i := range lists {
		if len(rest) < 4 {
			return fp, false
		}
		n := binary.BigEndian.Uint32(rest[:4])
		if uint32(len(rest)-4) < n {
			return fp, false
		}
		lists[i] = string(rest[4 : 4+n])
		rest = rest[4+n:]
	}

	algos := strings.Join([]string{lists[0], lists[2], lists[4], lists[6]}, ";")
	sum := md5.Sum([]byte(algos))
	fp.HASSH = hex.EncodeToString(sum[:])
	fp.HASSHAlgorithms = sanitizeSSHField(algos)
	return fp, true
}

// sanitizeSSHField keeps printable ASCII and bounds the length.
func sanitizeSSHField(s string) string {
	const max = 2048
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < max; i++ {
		if c := s[i]; c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	return b.String()
}
