package services

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"honeypot-orchestrator/backend/internal/database"
	"honeypot-orchestrator/backend/internal/logger"
)

func TestNewSessionIDIsTimeOrderedHex(t *testing.T) {
	a := NewSessionID(time.UnixMilli(1_700_000_000_000))
	b := NewSessionID(time.UnixMilli(1_700_000_000_001))
	if len(a) != 20 || strings.Trim(a, "0123456789abcdef") != "" {
		t.Fatalf("unexpected id format %q", a)
	}
	if !(a < b) {
		t.Fatalf("ids not time ordered: %q !< %q", a, b)
	}
}

// collect drains events until session_end arrives.
func collectUntilSessionEnd(t *testing.T, ch <-chan *database.Event) []*database.Event {
	t.Helper()
	var got []*database.Event
	deadline := time.After(5 * time.Second)
	for {
		select {
		case evt := <-ch:
			got = append(got, evt)
			if evt.EventType == "session_end" {
				return got
			}
		case <-deadline:
			t.Fatalf("no session_end; got %d events", len(got))
		}
	}
}

func TestTCPEventsCarrySessionID(t *testing.T) {
	el, events := logger.NewCaptureLogger(64)
	var svc *BaseTCPService
	svc = NewBaseTCPService("test_svc", "127.0.0.1", 0, el, nil, func(ctx context.Context, c net.Conn) error {
		ip, port := peerOf(c)
		svc.SessionForConn(c).SetAttr("username", "root")
		svc.SessionForConn(c).SetAttr("event_count", "spoofed") // reserved, must be ignored
		svc.LogEvent("connection", map[string]interface{}{"src_ip": ip, "src_port": port})
		svc.LogEvent("ssh_command", map[string]interface{}{"src_ip": ip, "src_port": port, "command": "id"})
		// An event about another peer is not attached to this session.
		svc.LogEvent("other", map[string]interface{}{"src_ip": ip, "src_port": port + 1})
		return nil
	})
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	<-events // service_started

	conn, err := net.Dial("tcp", svc.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	got := collectUntilSessionEnd(t, events)
	if len(got) != 4 {
		t.Fatalf("want 4 events, got %d", len(got))
	}
	sid := got[0].SessionID
	if sid == nil || len(*sid) != 20 {
		t.Fatalf("connection event has no session id: %v", sid)
	}
	if got[1].SessionID == nil || *got[1].SessionID != *sid {
		t.Fatal("command event not in the same session")
	}
	if got[2].SessionID != nil {
		t.Fatal("event for a different peer was attached to the session")
	}
	end := got[3]
	if end.SessionID == nil || *end.SessionID != *sid {
		t.Fatal("session_end does not carry the session id")
	}
	details := string(end.Details)
	for _, want := range []string{`"event_count":2`, `"username":"root"`, `"duration_ms":`, `"started_at":`} {
		if !strings.Contains(details, want) {
			t.Fatalf("session_end details missing %s: %s", want, details)
		}
	}
	if svc.OpenSessions() != 0 {
		t.Fatalf("session not unregistered: %d open", svc.OpenSessions())
	}
}

func TestSessionsAreDistinctPerConnection(t *testing.T) {
	el, events := logger.NewCaptureLogger(64)
	var svc *BaseTCPService
	svc = NewBaseTCPService("test_svc", "127.0.0.1", 0, el, nil, func(ctx context.Context, c net.Conn) error {
		ip, port := peerOf(c)
		svc.LogEvent("connection", map[string]interface{}{"src_ip": ip, "src_port": port})
		return nil
	})
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	<-events

	ids := map[string]bool{}
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", svc.listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range collectUntilSessionEnd(t, events) {
			if e.SessionID == nil {
				t.Fatalf("%s without session id", e.EventType)
			}
			ids[*e.SessionID] = true
		}
		c.Close()
	}
	if len(ids) != 3 {
		t.Fatalf("want 3 distinct sessions, got %d", len(ids))
	}
}
