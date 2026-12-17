package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Policy says which logins get a sandbox.
type Policy string

const (
	PolicyOff        Policy = "off"
	PolicyBreadcrumb Policy = "breadcrumb" // only logins with a planted credential
	PolicyAll        Policy = "all"        // every accepted Linux login
)

// ClientConfig is the decoy side's view of the broker.
type ClientConfig struct {
	Addr   string
	Token  string
	Policy Policy
}

// ClientConfigFromEnv reads HONEYPOT_SANDBOX_ADDR, _TOKEN and _POLICY.
// Without an address the sandbox is off.
func ClientConfigFromEnv() ClientConfig {
	c := ClientConfig{
		Addr:   os.Getenv("HONEYPOT_SANDBOX_ADDR"),
		Token:  os.Getenv("HONEYPOT_SANDBOX_TOKEN"),
		Policy: Policy(strings.ToLower(strings.TrimSpace(os.Getenv("HONEYPOT_SANDBOX_POLICY")))),
	}
	switch c.Policy {
	case PolicyOff, PolicyAll, PolicyBreadcrumb:
	default:
		c.Policy = PolicyBreadcrumb
	}
	if c.Addr == "" || c.Token == "" {
		c.Policy = PolicyOff
	}
	return c
}

// Wants reports whether a login should be sent to the sandbox.
func (c ClientConfig) Wants(breadcrumb bool) bool {
	switch c.Policy {
	case PolicyAll:
		return true
	case PolicyBreadcrumb:
		return breadcrumb
	}
	return false
}

// Session is an open sandbox session seen from the decoy.
type Session struct {
	Container string

	conn net.Conn
	r    frameReader
	wmu  sync.Mutex
}

// ErrUnavailable means the broker refused or could not be reached; the
// caller falls back to the emulated shell.
type ErrUnavailable struct{ Reason string }

func (e *ErrUnavailable) Error() string { return "sandbox unavailable: " + e.Reason }

// Open dials the broker and waits until the shell is running.
func Open(ctx context.Context, cfg ClientConfig, req Request) (*Session, error) {
	req.Token = cfg.Token
	var d net.Dialer
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	conn, err := d.DialContext(dctx, "tcp", cfg.Addr)
	cancel()
	if err != nil {
		return nil, &ErrUnavailable{"dial: " + err.Error()}
	}
	buf, _ := json.Marshal(req)
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
	if _, err := conn.Write(append(buf, '\n')); err != nil {
		conn.Close()
		return nil, &ErrUnavailable{"write: " + err.Error()}
	}
	r := bufio.NewReaderSize(conn, 64*1024)
	t, p, err := ReadFrame(r)
	if err != nil || t != FrameStatus {
		conn.Close()
		return nil, &ErrUnavailable{"no status from broker"}
	}
	var st Status
	if json.Unmarshal(p, &st) != nil || !st.OK {
		conn.Close()
		return nil, &ErrUnavailable{st.Reason}
	}
	_ = conn.SetDeadline(time.Time{})
	return &Session{Container: st.Container, conn: conn, r: frameReader{r}}, nil
}

func (s *Session) send(t byte, p []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return WriteFrame(s.conn, t, p)
}

// Write sends attacker input to the shell.
func (s *Session) Write(p []byte) (int, error) {
	for off := 0; off < len(p); off += maxFrame {
		end := off + maxFrame
		if end > len(p) {
			end = len(p)
		}
		if err := s.send(FrameData, p[off:end]); err != nil {
			return off, err
		}
	}
	return len(p), nil
}

func (s *Session) Resize(cols, rows int) { _ = s.send(FrameResize, EncodeResize(cols, rows)) }
func (s *Session) CloseInput()           { _ = s.send(FrameEOF, nil) }
func (s *Session) Close() error          { return s.conn.Close() }

// Hangup tells the broker the attacker is gone (the terminal hung up) while
// keeping the connection open for the exit status and the report.
func (s *Session) Hangup() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if cw, ok := s.conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = s.conn.Close()
}

// Result is everything the broker reports after the shell ended.
type Result struct {
	Exit   Exit
	Report *FSReport
	Files  []CapturedFile
}

type CapturedFile struct {
	Path string
	Data []byte
}

// Pump copies output to stdout/stderr until the shell exits; onExit is
// called as soon as the exit status is known (so the attacker's channel can
// close), then the filesystem report and files are collected.
func (s *Session) Pump(stdout, stderr io.Writer, onExit func(Exit)) (*Result, error) {
	res := &Result{Exit: Exit{Code: 255, Reason: "lost"}}
	exited := false
	for {
		t, p, err := s.r.ReadFrame()
		if err != nil {
			if exited && errors.Is(err, io.EOF) {
				return res, nil
			}
			if !exited && onExit != nil {
				onExit(res.Exit)
			}
			return res, err
		}
		switch t {
		case FrameStdout:
			_, _ = stdout.Write(p)
		case FrameStderr:
			_, _ = stderr.Write(p)
		case FrameExit:
			_ = json.Unmarshal(p, &res.Exit)
			exited = true
			if onExit != nil {
				onExit(res.Exit)
			}
			// The report can take a while; do not let a stuck broker
			// hold the connection forever.
			_ = s.conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		case FrameFSReport:
			var rep FSReport
			if json.Unmarshal(p, &rep) == nil {
				res.Report = &rep
			}
		case FrameFile:
			if path, data, err := DecodeFile(p); err == nil {
				res.Files = append(res.Files, CapturedFile{path, data})
			}
		default:
			return res, fmt.Errorf("unexpected frame %q", t)
		}
	}
}

// frameReader adapts a bufio.Reader for ReadFrame as a method.
type frameReader struct{ *bufio.Reader }

func (f frameReader) ReadFrame() (byte, []byte, error) { return ReadFrame(f.Reader) }
