package tcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"honeypot-orchestrator/backend/internal/profiles"
	"honeypot-orchestrator/backend/internal/sandbox"
	"honeypot-orchestrator/backend/internal/services"
)

// High-interaction step (roadmap G). A login that the policy selects (by
// default: one made with a planted credential, i.e. a person who read our
// bait and came back with it) gets a real bash in a disposable container
// instead of the emulated shell. The decoy only bridges bytes: the broker
// owns Docker. Everything is still recorded here, keystroke by keystroke.

var (
	sandboxCfgOnce sync.Once
	sandboxCfg     sandbox.ClientConfig
)

func sandboxConfig() sandbox.ClientConfig {
	sandboxCfgOnce.Do(func() { sandboxCfg = sandbox.ClientConfigFromEnv() })
	return sandboxCfg
}

// sandboxTarget is everything the bridge needs about one terminal: an SSH
// channel or a telnet connection.
type sandboxTarget struct {
	in     io.Reader // attacker input (already recorded)
	out    io.Writer // shell stdout (recorded)
	errOut io.Writer // shell stderr; out when the transport has none
	// finish ends the attacker's side once the shell exited (called once).
	finish func(code int)
	// recordInput records the command of an exec request, which never
	// passes through in.
	recordInput func([]byte)
	cmdEvent    string // ssh_command or telnet_command
	service     *services.BaseTCPService
	profile     *profiles.HoneypotProfile

	resize    <-chan [2]int
	user      string
	srcIP     string
	srcPort   int
	sessionID string
	term      string
	cols      int
	rows      int
	tty       bool
	command   string
}

// sandboxFiles copies the bait files from the emulated filesystem (with any
// change the attacker made there) so the real box tells the same story.
func sandboxFiles(p linuxPersona, srcIP string) []sandbox.File {
	fs := linuxFSFor(p, srcIP)
	var out []sandbox.File
	for fp := range breadcrumbFiles {
		n, ok := fs.Stat(fp)
		if !ok || n.dir {
			continue
		}
		if _, known := sandbox.Users[n.owner]; !known {
			continue
		}
		out = append(out, sandbox.File{Path: fp, Mode: n.mode, Owner: n.owner, Content: append([]byte(nil), n.data...)})
	}
	return out
}

// sshSandboxTarget wraps an SSH channel.
func sshSandboxTarget(svc *services.BaseTCPService, prof *profiles.HoneypotProfile, ch *recordedChannel) sandboxTarget {
	return sandboxTarget{
		in: ch, out: ch, errOut: ch.Stderr(),
		finish: func(code int) {
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
			ch.Close()
		},
		recordInput: ch.rec.Input,
		cmdEvent:    "ssh_command",
		service:     svc,
		profile:     prof,
	}
}

// runSandbox bridges the terminal into a sandbox. It returns false, having
// written nothing to the attacker, when no sandbox could be opened; the
// caller then runs the emulated shell.
func runSandbox(t sandboxTarget) bool {
	cfg := sandboxConfig()
	prof := t.profile
	logEvent := t.service.LogEvent
	p := linuxPersonaFor(prof)
	base := map[string]interface{}{"src_ip": t.srcIP, "src_port": t.srcPort, "profile": prof.Name, "username": t.user}
	// Set explicitly: the report arrives after the attacker disconnected,
	// when the connection can no longer be mapped to its session.
	if t.sessionID != "" {
		base["session_id"] = t.sessionID
	}
	with := func(extra map[string]interface{}) map[string]interface{} {
		m := make(map[string]interface{}, len(base)+len(extra))
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	sess, err := sandbox.Open(ctx, cfg, sandbox.Request{
		SessionID: t.sessionID, SrcIP: t.srcIP, User: t.user, Hostname: p.Hostname,
		Term: t.term, Cols: t.cols, Rows: t.rows, TTY: t.tty, Command: t.command,
		Files: sandboxFiles(p, t.srcIP),
	})
	cancel()
	if err != nil {
		logEvent("sandbox_unavailable", with(map[string]interface{}{
			"reason":  err.Error(),
			"summary": fmt.Sprintf("Sandbox not available for %s, emulated shell used: %v", t.srcIP, err),
		}))
		return false
	}
	defer sess.Close()
	started := time.Now()
	mode := "shell"
	if !t.tty {
		mode = "exec"
	}
	logEvent("sandbox_started", with(map[string]interface{}{
		"container": sess.Container,
		"mode":      mode,
		"summary":   fmt.Sprintf("Attacker %s moved to a disposable sandbox (%s, user %s)", t.srcIP, mode, t.user),
	}))

	cmdFields := func(cmd string, approx bool) map[string]interface{} {
		f := with(map[string]interface{}{
			"command": cmd,
			"mode":    "sandbox",
			"summary": fmt.Sprintf("Sandbox command by '%s': %s", t.user, cmd),
		})
		if approx {
			f["approximate"] = true
		}
		return f
	}
	onCommand := func(cmd string, approx bool) {
		logEvent(t.cmdEvent, cmdFields(cmd, approx))
		// The sandbox has no network: fetch what the attacker tried to
		// download ourselves (with the usual SSRF guards) for analysis.
		lc := strings.ToLower(cmd)
		if strings.Contains(lc, "wget") || strings.Contains(lc, "curl") || strings.Contains(lc, "tftp") {
			if u := extractDownloadURL(cmd); u != "" {
				name := path.Base(strings.SplitN(u, "?", 2)[0])
				go captureDownload(u, name, t.srcIP, with(map[string]interface{}{"source": "sandbox"}), logEvent)
			}
		}
	}

	if t.tty {
		_, _ = t.out.Write(crlf([]byte(linuxMOTD(p))))
	} else {
		t.recordInput([]byte(t.command + "\n"))
		onCommand(t.command, false)
	}

	// Input: channel -> sandbox, with line reconstruction for the log.
	go func() {
		lc := &lineCapture{emit: onCommand}
		buf := make([]byte, 32*1024)
		for {
			n, err := t.in.Read(buf)
			if n > 0 {
				if t.tty {
					lc.feed(buf[:n])
				}
				if _, werr := sess.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				if t.tty {
					// The terminal is gone: hang up, as sshd/telnetd would.
					sess.Hangup()
				} else if err == io.EOF {
					sess.CloseInput()
				}
				return
			}
		}
	}()
	go func() {
		for sz := range t.resize {
			sess.Resize(sz[0], sz[1])
		}
	}()

	var once sync.Once
	finish := func(ex sandbox.Exit) {
		once.Do(func() { t.finish(ex.Code) })
	}
	res, _ := sess.Pump(t.out, t.errOut, finish)
	finish(res.Exit)

	changes := 0
	if res.Report != nil {
		changes = len(res.Report.Changes)
	}
	logEvent("sandbox_ended", with(map[string]interface{}{
		"container":   sess.Container,
		"exit_code":   res.Exit.Code,
		"end_reason":  res.Exit.Reason,
		"duration_ms": time.Since(started).Milliseconds(),
		"fs_changes":  changes,
		"summary":     fmt.Sprintf("Sandbox session of %s ended after %s (exit %d, %d filesystem changes)", t.srcIP, time.Since(started).Round(time.Second), res.Exit.Code, changes),
	}))
	if res.Report != nil && (changes > 0 || len(res.Report.Skipped) > 0) {
		list := make([]string, 0, len(res.Report.Changes))
		for _, c := range res.Report.Changes {
			list = append(list, c.Kind+" "+c.Path)
		}
		logEvent("sandbox_fs_changes", with(map[string]interface{}{
			"container": sess.Container,
			"changes":   list,
			"truncated": res.Report.Truncated,
			"skipped":   res.Report.Skipped,
			"summary":   fmt.Sprintf("Attacker %s changed %d paths in the sandbox", t.srcIP, changes),
		}))
	}
	for _, f := range res.Files {
		logSandboxFile(logEvent, t.srcIP, f, with)
	}
	return true
}

// logSandboxFile stores and analyses a file the attacker left behind.
func logSandboxFile(logEvent func(string, map[string]interface{}), srcIP string, f sandbox.CapturedFile, with func(map[string]interface{}) map[string]interface{}) {
	name := path.Base(f.Path)
	sum := sha256.Sum256(f.Data)
	malwareType, details := services.AnalyzePayload(name, f.Data)
	logEvent("captured_payload", with(map[string]interface{}{
		"source":       "sandbox",
		"sandbox_path": f.Path,
		"filename":     name,
		"file_size":    len(f.Data),
		"sha256":       hex.EncodeToString(sum[:]),
		"malware_type": malwareType,
		"details":      details,
		"stored_path":  storeCapturedPayload(srcIP, name, f.Data),
		"summary":      fmt.Sprintf("File '%s' left in the sandbox by %s. Type: %s", f.Path, srcIP, malwareType),
	}))
}

// lineCapture rebuilds typed command lines from raw terminal input. It is
// a log aid, not the record: the TTY recording is authoritative. Lines that
// used completion, history or cursor keys are marked approximate because
// the shell, not the keystrokes, decided their final text.
type lineCapture struct {
	emit   func(cmd string, approximate bool)
	line   []rune
	approx bool
	esc    int // 0 none, 1 after ESC, 2 inside CSI/SS3
	utf    []byte
}

const lineCaptureMax = 4096

func (l *lineCapture) feed(p []byte) {
	for _, b := range p {
		switch l.esc {
		case 1:
			if b == '[' || b == 'O' {
				l.esc = 2
			} else {
				l.esc = 0
			}
			l.approx = true
			continue
		case 2:
			if b >= 0x40 && b <= 0x7e {
				l.esc = 0
			}
			continue
		}
		switch {
		case b == 0x1b:
			l.esc = 1
		case b == '\r' || b == '\n':
			l.flush()
		case b == 0x7f || b == 0x08:
			if len(l.line) > 0 {
				l.line = l.line[:len(l.line)-1]
			}
		case b == 0x15 || b == 0x03: // ^U, ^C discard the line
			l.line, l.approx = l.line[:0], false
		case b == '\t' || b == 0x12 || b == 0x10 || b == 0x0e: // completion, ^R, ^P, ^N
			l.approx = true
		case b < 0x20:
			// other control keys
		case b < 0x80:
			l.add(rune(b))
		default:
			l.utf = append(l.utf, b)
			if r := []rune(string(l.utf)); len(l.utf) >= 4 || (len(r) == 1 && r[0] != 0xfffd) {
				l.add(r[0])
				l.utf = l.utf[:0]
			}
		}
	}
}

func (l *lineCapture) add(r rune) {
	if len(l.line) < lineCaptureMax {
		l.line = append(l.line, r)
	}
}

func (l *lineCapture) flush() {
	cmd := strings.TrimSpace(string(l.line))
	if cmd != "" || l.approx {
		if cmd == "" {
			cmd = "(edited from history)"
		}
		l.emit(cmd, l.approx)
	}
	l.line, l.approx = l.line[:0], false
}
