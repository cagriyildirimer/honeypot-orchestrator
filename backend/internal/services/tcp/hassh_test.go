package tcp

import (
	"bufio"
	"strings"

	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"golang.org/x/crypto/ssh"
	"testing"
)

func sshNameList(s string) []byte {
	b := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(b, uint32(len(s)))
	copy(b[4:], s)
	return b
}

func buildClientHello(version string, lists [10]string) []byte {
	payload := []byte{sshMsgKexInit}
	payload = append(payload, make([]byte, 16)...) // cookie
	for _, l := range lists {
		payload = append(payload, sshNameList(l)...)
	}
	payload = append(payload, 0, 0, 0, 0, 0) // first_kex_packet_follows + reserved
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	pkt := make([]byte, 5)
	binary.BigEndian.PutUint32(pkt, uint32(1+len(payload)+pad))
	pkt[4] = byte(pad)
	pkt = append(pkt, payload...)
	pkt = append(pkt, make([]byte, pad)...)
	return append([]byte(version+"\r\n"), pkt...)
}

func TestParseSSHClientHelloHASSH(t *testing.T) {
	lists := [10]string{
		"curve25519-sha256,diffie-hellman-group14-sha256",
		"ssh-ed25519,rsa-sha2-512",
		"aes128-ctr,aes256-gcm@openssh.com", "aes128-ctr",
		"hmac-sha2-256", "hmac-sha2-256",
		"none,zlib@openssh.com", "none",
		"", "",
	}
	fp, ok := parseSSHClientHello(buildClientHello("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", lists))
	if !ok {
		t.Fatal("parse failed")
	}
	if fp.ClientVersion != "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13" {
		t.Fatalf("client version %q", fp.ClientVersion)
	}
	algos := "curve25519-sha256,diffie-hellman-group14-sha256;aes128-ctr,aes256-gcm@openssh.com;hmac-sha2-256;none,zlib@openssh.com"
	sum := md5.Sum([]byte(algos))
	if fp.HASSH != hex.EncodeToString(sum[:]) || fp.HASSHAlgorithms != algos {
		t.Fatalf("hassh mismatch: %s %s", fp.HASSH, fp.HASSHAlgorithms)
	}
}

func TestParseSSHClientHelloRejectsGarbage(t *testing.T) {
	cases := map[string][]byte{
		"empty":       nil,
		"no version":  []byte("GET / HTTP/1.1\r\n\r\n"),
		"no packet":   []byte("SSH-2.0-x\r\n"),
		"huge length": append([]byte("SSH-2.0-x\r\n"), 0xff, 0xff, 0xff, 0xff, 4, 20),
		"truncated":   buildClientHello("SSH-2.0-x", [10]string{"a", "b", "c", "d", "e", "f", "g", "h", "", ""})[:40],
	}
	for name, data := range cases {
		if _, ok := parseSSHClientHello(data); ok {
			t.Errorf("%s: parsed garbage", name)
		}
	}
	// Version is still reported when only the KEXINIT is missing.
	if fp, _ := parseSSHClientHello([]byte("SSH-2.0-libssh_0.9.6\r\n")); fp.ClientVersion != "SSH-2.0-libssh_0.9.6" {
		t.Errorf("version lost: %q", fp.ClientVersion)
	}
	// Control characters never reach the event.
	if fp, _ := parseSSHClientHello([]byte("SSH-2.0-evil\x1b[31m\r\n")); fp.ClientVersion != "SSH-2.0-evil[31m" {
		t.Errorf("control chars kept: %q", fp.ClientVersion)
	}
}

type echoSink struct{ ssh.Channel }

func (echoSink) Write(p []byte) (int, error) { return len(p), nil }

func TestReadLineAcceptsCRLFAndCR(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("whoami\runame -a\r\nid\nls\r\x00pwd\r"))
	var got []string
	for {
		line, err := readLine(r, echoSink{})
		if err != nil {
			break
		}
		got = append(got, string(line))
	}
	want := []string{"whoami", "uname -a", "id", "ls", "pwd"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestSSHHostKeysPersist(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HONEYPOT_STATE_DIR", dir)
	first, err := sshHostKeys("ssh_persist_test")
	if err != nil || len(first) != 3 {
		t.Fatalf("keys: %v %d", err, len(first))
	}
	// Simulate a restart: drop the in-process cache and load from disk.
	hostKeyMu.Lock()
	delete(hostKeyCache, "ssh_persist_test")
	hostKeyMu.Unlock()
	second, err := sshHostKeys("ssh_persist_test")
	if err != nil {
		t.Fatal(err)
	}
	for i := range first {
		if string(first[i].PublicKey().Marshal()) != string(second[i].PublicKey().Marshal()) {
			t.Fatalf("key %d changed across restart", i)
		}
	}
	if first[0].PublicKey().Type() != "ssh-rsa" || first[2].PublicKey().Type() != "ssh-ed25519" {
		t.Fatalf("unexpected key types %s %s", first[0].PublicKey().Type(), first[2].PublicKey().Type())
	}
}
