package sandbox

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func validReq() Request {
	return Request{SessionID: "0a1b2c", SrcIP: "203.0.113.7", User: "deploy", Hostname: "ubuntu-srv", Term: "xterm-256color", TTY: true}
}

func TestValidateRejectsHostileRequests(t *testing.T) {
	ok := validReq()
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	cases := map[string]func(r *Request){
		"unknown user":    func(r *Request) { r.User = "nobody" },
		"www-data login":  func(r *Request) { r.User = "www-data" },
		"hostname inject": func(r *Request) { r.Hostname = "a;rm -rf" },
		"term inject":     func(r *Request) { r.Term = "xterm\nEVIL=1" },
		"session id":      func(r *Request) { r.SessionID = "../../x" },
		"exec no command": func(r *Request) { r.TTY = false },
		"nul in command":  func(r *Request) { r.Command = "id\x00" },
		"relative path":   func(r *Request) { r.Files = []File{{Path: "etc/passwd", Owner: "root"}} },
		"dotdot path":     func(r *Request) { r.Files = []File{{Path: "/tmp/../etc/shadow", Owner: "root"}} },
		"root path":       func(r *Request) { r.Files = []File{{Path: "/", Owner: "root"}} },
		"setuid mode":     func(r *Request) { r.Files = []File{{Path: "/tmp/x", Owner: "root", Mode: 04755}} },
		"bad owner":       func(r *Request) { r.Files = []File{{Path: "/tmp/x", Owner: "mallory"}} },
		"big file":        func(r *Request) { r.Files = []File{{Path: "/tmp/x", Owner: "root", Content: make([]byte, 70000)}} },
		"too many files":  func(r *Request) { r.Files = make([]File, 17) },
		"long command":    func(r *Request) { r.Command = strings.Repeat("a", 9000) },
	}
	for name, mut := range cases {
		r := validReq()
		mut(&r)
		if r.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFrames(t *testing.T) {
	var b bytes.Buffer
	_ = WriteFrame(&b, FrameData, []byte("ls -la\r"))
	_ = WriteFrame(&b, FrameResize, EncodeResize(132, 43))
	_ = WriteFrame(&b, FrameFile, EncodeFile("/tmp/x.sh", []byte("#!/bin/sh\n")))
	ty, p, err := ReadFrame(&b)
	if err != nil || ty != FrameData || string(p) != "ls -la\r" {
		t.Fatalf("data frame: %c %q %v", ty, p, err)
	}
	ty, p, _ = ReadFrame(&b)
	if c, r, ok := DecodeResize(p); ty != FrameResize || !ok || c != 132 || r != 43 {
		t.Fatalf("resize frame: %d %d", c, r)
	}
	ty, p, _ = ReadFrame(&b)
	if path, data, err := DecodeFile(p); ty != FrameFile || err != nil || path != "/tmp/x.sh" || string(data) != "#!/bin/sh\n" {
		t.Fatalf("file frame: %q %q %v", path, data, err)
	}
	// An oversized non-file frame is refused before allocation.
	b.Reset()
	b.Write([]byte{FrameStdout, 0x7f, 0xff, 0xff, 0xff})
	if _, _, err := ReadFrame(&b); err == nil {
		t.Fatal("oversized frame accepted")
	}
}

func TestPolicy(t *testing.T) {
	t.Setenv("HONEYPOT_SANDBOX_ADDR", "")
	t.Setenv("HONEYPOT_SANDBOX_TOKEN", "x")
	if ClientConfigFromEnv().Wants(true) {
		t.Fatal("no address must mean off")
	}
	t.Setenv("HONEYPOT_SANDBOX_ADDR", "broker:7022")
	c := ClientConfigFromEnv()
	if !c.Wants(true) || c.Wants(false) {
		t.Fatal("default policy must be breadcrumb-only")
	}
	t.Setenv("HONEYPOT_SANDBOX_POLICY", "all")
	if !ClientConfigFromEnv().Wants(false) {
		t.Fatal("policy all")
	}
	t.Setenv("HONEYPOT_SANDBOX_POLICY", "off")
	if ClientConfigFromEnv().Wants(true) {
		t.Fatal("policy off")
	}
}

func TestIgnoredPaths(t *testing.T) {
	for _, p := range []string{"/proc", "/proc/1/status", "/dev/pts/0", "/run/utmp"} {
		if !ignoredPath(p) {
			t.Errorf("%s not ignored", p)
		}
	}
	for _, p := range []string{"/process", "/tmp/x", "/home/deploy/.bash_history"} {
		if ignoredPath(p) {
			t.Errorf("%s ignored", p)
		}
	}
}

func TestDropParentDirs(t *testing.T) {
	in := []Change{{"/tmp", "modified"}, {"/tmp/x.sh", "added"}, {"/root", "modified"}, {"/etc/passwd", "modified"}, {"/var/www/html", "modified"}}
	out := dropParentDirs(in, []File{{Path: "/root/.bash_history"}, {Path: "/var/www/html/.env"}})
	if len(out) != 2 || out[0].Path != "/tmp/x.sh" || out[1].Path != "/etc/passwd" {
		t.Fatalf("got %+v", out)
	}
}

func readyBox(ip string, refs int) *box {
	bx := &box{ip: ip, ready: make(chan struct{}), id: "0123456789abcdef", created: time.Now(), refs: refs,
		reported: map[string]string{}, returned: map[string]int64{}}
	close(bx.ready)
	return bx
}

func TestBoxSharingAndLimits(t *testing.T) {
	b := &Broker{cfg: BrokerConfig{MaxSessions: 2, PerIPSessions: 2, Lifetime: time.Hour}, boxes: map[string]*box{}}
	b.boxes["203.0.113.1"] = readyBox("203.0.113.1", 1)
	b.boxes["203.0.113.2"] = readyBox("203.0.113.2", 0)

	// A second window of the same attacker joins the same box.
	bx, err := b.acquire(context.Background(), &Request{SrcIP: "203.0.113.1"})
	if err != nil || bx != b.boxes["203.0.113.1"] || bx.refs != 2 {
		t.Fatalf("join: %v refs=%d", err, bx.refs)
	}
	// A third one is refused (per-IP limit) and falls back to emulation.
	if _, err := b.acquire(context.Background(), &Request{SrcIP: "203.0.113.1"}); !errors.Is(err, errBusy) {
		t.Fatalf("per-IP limit: %v", err)
	}
	// A new attacker cannot get a box while all boxes are taken.
	if _, err := b.acquire(context.Background(), &Request{SrcIP: "203.0.113.3"}); !errors.Is(err, errBusy) {
		t.Fatalf("global limit: %v", err)
	}
	// A box past its lifetime is not joined any more.
	b.boxes["203.0.113.2"].created = time.Now().Add(-2 * time.Hour)
	if _, err := b.acquire(context.Background(), &Request{SrcIP: "203.0.113.2"}); !errors.Is(err, errBusy) {
		t.Fatalf("lifetime: %v", err)
	}
	b.release(bx)
	b.release(bx)
	if bx.refs != 0 || bx.idleSince.IsZero() {
		t.Fatalf("release: refs=%d", bx.refs)
	}
}
