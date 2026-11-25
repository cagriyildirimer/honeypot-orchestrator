package tcp

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestIsPublicAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "10.1.2.3", "172.17.0.2", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd00::1",
		"::ffff:127.0.0.1", "198.18.0.1",
	}
	for _, s := range blocked {
		if isPublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}
	for _, s := range allowed {
		if !isPublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func TestFetchPayloadBlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secret-internal-data"))
	}))
	defer srv.Close()

	data, status := fetchPayload(context.Background(), srv.URL+"/x")
	if status != "blocked_destination" || len(data) != 0 {
		t.Fatalf("expected loopback fetch to be blocked, got status=%q len=%d", status, len(data))
	}
}

func TestFetchPayloadRejectsSchemes(t *testing.T) {
	for _, u := range []string{"file:///etc/passwd", "gopher://127.0.0.1:6379/_x", "ftp://1.1.1.1/a"} {
		if _, status := fetchPayload(context.Background(), u); status != "unsupported_url" {
			t.Errorf("%s: expected unsupported_url, got %s", u, status)
		}
	}
}

func TestFetchPayloadDisabled(t *testing.T) {
	t.Setenv("HONEYPOT_PAYLOAD_FETCH", "false")
	if _, status := fetchPayload(context.Background(), "http://1.1.1.1/"); status != "fetch_disabled" {
		t.Fatalf("expected fetch_disabled, got %s", status)
	}
}

func TestSanitizeFilename(t *testing.T) {
	cases := map[string]string{
		"../../etc/passwd": "passwd",
		"..":               "download.bin",
		"a b;rm -rf.sh":    "a_b_rm_-rf.sh",
		"..\\..\\win.ini":  "win.ini",
		"":                 "download.bin",
	}
	for in, want := range cases {
		if got := sanitizeFilename(in); got != want {
			t.Errorf("sanitizeFilename(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseDownloadArgs(t *testing.T) {
	u, f := parseDownloadArgs("curl", "-s -o out.sh http://1.2.3.4/bins/x86.sh")
	if u != "http://1.2.3.4/bins/x86.sh" || f != "x86.sh" {
		t.Fatalf("got url=%q file=%q", u, f)
	}
	u, f = parseDownloadArgs("wget", "1.2.3.4/a.sh")
	if u != "http://1.2.3.4/a.sh" || f != "a.sh" {
		t.Fatalf("got url=%q file=%q", u, f)
	}
}

func TestRunDownloadCommandNeverEchoesRealContent(t *testing.T) {
	t.Setenv("HONEYPOT_PAYLOAD_FETCH", "false")
	var out bytes.Buffer
	var stored []byte
	var loggedType string
	resp := runDownloadCommand(&out, "wget", "http://169.254.169.254/latest/meta-data", "203.0.113.9",
		map[string]interface{}{"src_ip": "203.0.113.9"},
		func(evt string, _ map[string]interface{}) { loggedType = evt },
		func(_ string, c []byte) { stored = c })

	if !bytes.Equal(stored, fakeDownloadedScript) {
		t.Fatalf("virtual file must contain the fake stub, got %q", stored)
	}
	if loggedType != "download_attempt" {
		t.Fatalf("expected download_attempt event, got %q", loggedType)
	}
	if !strings.Contains(resp, "Saving to") {
		t.Fatalf("unexpected response %q", resp)
	}
}

func TestValidateActiveModeTarget(t *testing.T) {
	if addr, ok := validateActiveModeTarget("203.0.113.5", 203, 0, 113, 5, 200, 10); !ok || addr != "203.0.113.5:51210" {
		t.Fatalf("own address should be allowed, got %q %v", addr, ok)
	}
	if _, ok := validateActiveModeTarget("::ffff:203.0.113.5", 203, 0, 113, 5, 200, 10); !ok {
		t.Fatal("IPv4-mapped client address should match")
	}
	bad := [][6]int{
		{172, 17, 0, 2, 21, 56},   // internal host (postgres-style bounce)
		{8, 8, 8, 8, 200, 10},     // third party
		{203, 0, 113, 5, 0, 22},   // privileged port
		{203, 0, 113, 5, 300, 10}, // out of range octet
	}
	for _, b := range bad {
		if _, ok := validateActiveModeTarget("203.0.113.5", b[0], b[1], b[2], b[3], b[4], b[5]); ok {
			t.Errorf("PORT %v should be rejected", b)
		}
	}
}
