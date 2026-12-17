package tcp

import (
	"bufio"
	"bytes"
	"image/png"
	"io"
	"net/http"
	"strings"
	"testing"

	"honeypot-orchestrator/backend/internal/profiles"
)

func parseReply(t *testing.T, raw []byte, method string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, "/", nil)
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), req)
	if err != nil {
		t.Fatalf("not a valid HTTP response: %v\n%s", err, raw)
	}
	body, _ := io.ReadAll(resp.Body)
	return resp, body
}

func TestHTTPPersonaPerProfile(t *testing.T) {
	t.Setenv("HONEYPOT_HTTP_PERSONA", "")
	if p := httpPersonaFor(profiles.GetProfile("linux_server")); p != httpPersonaNginx {
		t.Fatalf("linux: %s", p)
	}
	if p := httpPersonaFor(profiles.GetProfile("windows_server")); p != httpPersonaIIS {
		t.Fatalf("windows: %s", p)
	}
	t.Setenv("HONEYPOT_HTTP_PERSONA", "FortiGate")
	if p := httpPersonaFor(profiles.GetProfile("linux_server")); p != httpPersonaFortiGate {
		t.Fatalf("override: %s", p)
	}
}

func TestNginxPersona(t *testing.T) {
	prof := profiles.GetProfile("linux_server")
	resp, body := parseReply(t, nginxResponse("GET", "/", prof), "GET")
	if resp.StatusCode != 200 || resp.Header.Get("Server") != "nginx/1.18.0 (Ubuntu)" || string(body) != nginxDefaultPage {
		t.Fatalf("GET /: %d %v", resp.StatusCode, resp.Header)
	}
	if resp.Header.Get("ETag") == "" || resp.Header.Get("Last-Modified") == "" {
		t.Fatal("static file headers missing")
	}
	// The shell shows the same file.
	sh, _ := newTestShell(t, "root")
	if got := run(sh, "cat /var/www/html/index.html"); got != nginxDefaultPage {
		t.Fatal("shell and HTTP disagree on index.html")
	}
	resp, body = parseReply(t, nginxResponse("GET", "/.env", prof), "GET")
	if resp.StatusCode != 404 || !strings.Contains(string(body), "<center>nginx/1.18.0 (Ubuntu)</center>") {
		t.Fatalf("404: %d %s", resp.StatusCode, body)
	}
	if resp, _ = parseReply(t, nginxResponse("POST", "/", prof), "POST"); resp.StatusCode != 405 {
		t.Fatalf("POST /: %d", resp.StatusCode)
	}
	raw := nginxResponse("HEAD", "/", prof)
	if !bytes.HasSuffix(raw, []byte("\r\n\r\n")) {
		t.Fatal("HEAD carried a body")
	}
	for _, r := range [][]byte{raw, nginxResponse("GET", "/x", prof), httpHeaderTooLarge(httpPersonaNginx)} {
		if bytes.Contains(bytes.ToLower(r), []byte("forti")) {
			t.Fatalf("FortiGate leaks into nginx: %s", r)
		}
	}
}

func TestIISPersona(t *testing.T) {
	resp, body := parseReply(t, iisResponse("GET", "/"), "GET")
	if resp.StatusCode != 200 || resp.Header.Get("Server") != "Microsoft-IIS/10.0" || !strings.Contains(string(body), "IIS Windows Server") {
		t.Fatalf("GET /: %d %v", resp.StatusCode, resp.Header)
	}
	resp, body = parseReply(t, iisResponse("GET", "/iisstart.png"), "GET")
	if resp.Header.Get("Content-Type") != "image/png" {
		t.Fatal(resp.Header)
	}
	if img, err := png.Decode(bytes.NewReader(body)); err != nil || img.Bounds().Dx() != 960 {
		t.Fatalf("iisstart.png: %v", err)
	}
	resp, body = parseReply(t, iisResponse("GET", "/admin"), "GET")
	if resp.StatusCode != 404 || !strings.Contains(string(body), "404 - File or directory not found.") {
		t.Fatalf("404: %d", resp.StatusCode)
	}
	if resp, _ = parseReply(t, iisResponse("POST", "/"), "POST"); resp.StatusCode != 405 || resp.Header.Get("Allow") == "" {
		t.Fatalf("POST /: %d %v", resp.StatusCode, resp.Header)
	}
	if resp, _ = parseReply(t, httpHeaderTooLarge(httpPersonaIIS), "GET"); resp.Header.Get("Server") != "Microsoft-HTTPAPI/2.0" {
		t.Fatal(resp.Header)
	}
}
