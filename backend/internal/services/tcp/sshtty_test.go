package tcp

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"honeypot-orchestrator/backend/internal/services"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"honeypot-orchestrator/backend/internal/database"
	"honeypot-orchestrator/backend/internal/logger"
	"honeypot-orchestrator/backend/internal/profiles"
)

func startTestSSH(t *testing.T) (*SSHHoneypot, *logger.EventLogger, <-chan *database.Event) {
	t.Helper()
	el, events := logger.NewCaptureLogger(256)
	hp := NewSSHHoneypot("ssh_linux", "127.0.0.1", 0, el, nil, profiles.GetProfile("linux_server"))
	if err := hp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hp.Stop() })
	return hp, el, events
}

func dialTestSSH(t *testing.T, hp *SSHHoneypot) *ssh.Client {
	t.Helper()
	pw := []string{"123456", services.DefaultWeakCredentials["root"]}
	i := 0
	cfg := &ssh.ClientConfig{
		User: "root",
		Auth: []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.PasswordCallback(func() (string, error) {
			p := pw[i%len(pw)]
			i++
			return p, nil
		}), 3)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	c, err := ssh.Dial("tcp", hp.baseService.ListenAddr(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func waitRecording(t *testing.T, el *logger.EventLogger) *database.TTYRecording {
	t.Helper()
	select {
	case rec := <-el.CapturedRecordings():
		return rec
	case <-time.After(5 * time.Second):
		t.Fatal("no recording saved")
		return nil
	}
}

func castText(t *testing.T, rec *database.TTYRecording) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(rec.CastGz))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(zr)
	return string(b)
}

func TestSSHShellIsRecorded(t *testing.T) {
	hp, el, _ := startTestSSH(t)
	client := dialTestSSH(t, hp)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestPty("xterm", 50, 132, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	stdin, _ := sess.StdinPipe()
	var out bytes.Buffer
	sess.Stdout = &out
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	// Typed like a human: a typo fixed with backspace, Enter as CR.
	for _, chunk := range []string{"who", "amx", "\x7f", "i", "\r", "exit\r"} {
		stdin.Write([]byte(chunk))
		time.Sleep(20 * time.Millisecond)
	}
	sess.Wait()

	if !strings.Contains(out.String(), "root\r\n") {
		t.Fatalf("whoami did not answer: %q", out.String())
	}
	rec := waitRecording(t, el)
	if rec.SessionID == "" || rec.Width != 132 || rec.Height != 50 || rec.BytesIn == 0 {
		t.Fatalf("unexpected recording meta %+v", rec)
	}
	cast := castText(t, rec)
	for _, want := range []string{`"TERM":"xterm"`, `"i","amx"`, "\"i\",\"\x7f\"", `"o","root\r\n"`} {
		if !strings.Contains(cast, want) {
			t.Fatalf("recording lacks %s:\n%s", want, cast)
		}
	}
}

func TestSSHExecRunsAndIsLogged(t *testing.T) {
	hp, el, events := startTestSSH(t)
	client := dialTestSSH(t, hp)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output("whoami; uname -a")
	if err != nil {
		t.Fatalf("exec failed: %v", err)
	}
	if !strings.Contains(string(out), "root") || !strings.Contains(string(out), "Linux") {
		t.Fatalf("unexpected exec output %q", out)
	}

	var sawExec bool
	deadline := time.After(5 * time.Second)
	for !sawExec {
		select {
		case evt := <-events:
			if evt.EventType == "ssh_command" && strings.Contains(string(evt.Details), `"mode":"exec"`) {
				sawExec = evt.SessionID != nil
			}
		case <-deadline:
			t.Fatal("no exec ssh_command event with a session id")
		}
	}
	if cast := castText(t, waitRecording(t, el)); !strings.Contains(cast, "whoami; uname -a") {
		t.Fatalf("exec command not in recording:\n%s", cast)
	}
}

func TestSSHExecExitStatus(t *testing.T) {
	hp, _, _ := startTestSSH(t)
	client := dialTestSSH(t, hp)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output(`cd /tmp && echo "in $PWD"; cat /nope; exit 3`)
	var exitErr *ssh.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 3 {
		t.Fatalf("want exit status 3, got %v", err)
	}
	if string(out) != "in /tmp\n" { // stderr travels separately
		t.Fatalf("exec stdout %q", out)
	}
}
