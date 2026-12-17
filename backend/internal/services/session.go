package services

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Session is one attacker TCP connection to a decoy service. Every event the
// service logs for that connection carries the session ID, so the panel can
// replay what one attacker did, step by step, in order.
type Session struct {
	ID      string
	Service string
	SrcIP   string
	SrcPort int
	Started time.Time

	events atomic.Int64

	mu    sync.Mutex
	attrs map[string]interface{}
}

// NewSessionID returns a 20-character, time-ordered ID: 12 hex digits of
// Unix milliseconds followed by 8 random hex digits. Sorting IDs as strings
// sorts sessions by start time.
func NewSessionID(now time.Time) string {
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%012x%s", now.UnixMilli()&0xffffffffffff, hex.EncodeToString(rnd[:]))
}

// SetAttr records a session-level fact (client version, fingerprint, user
// name, ...) that is repeated in the session_end summary event.
func (s *Session) SetAttr(key string, value interface{}) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.attrs == nil {
		s.attrs = make(map[string]interface{})
	}
	s.attrs[key] = value
	s.mu.Unlock()
}

// EventCount is the number of events logged in this session so far.
func (s *Session) EventCount() int64 {
	if s == nil {
		return 0
	}
	return s.events.Load()
}

func (s *Session) attrsCopy() map[string]interface{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]interface{}, len(s.attrs))
	for k, v := range s.attrs {
		out[k] = v
	}
	return out
}

func sessionKey(ip string, port int) string {
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

// sessionReservedFields are written by closeSession itself; attributes may
// not overwrite them.
var sessionReservedFields = map[string]struct{}{
	"src_ip": {}, "src_port": {}, "session_id": {}, "started_at": {},
	"duration_ms": {}, "event_count": {}, "summary": {}, "service": {}, "event_type": {},
}

// openSession registers a session for an accepted connection.
func (s *BaseTCPService) openSession(ip string, port int) *Session {
	now := time.Now()
	sess := &Session{
		ID:      NewSessionID(now),
		Service: s.name,
		SrcIP:   ip,
		SrcPort: port,
		Started: now,
	}
	s.sessMu.Lock()
	if s.sessions == nil {
		s.sessions = make(map[string]*Session)
	}
	s.sessions[sessionKey(ip, port)] = sess
	s.sessMu.Unlock()
	return sess
}

// closeSession unregisters the session and logs its session_end summary.
func (s *BaseTCPService) closeSession(sess *Session) {
	if sess == nil {
		return
	}
	key := sessionKey(sess.SrcIP, sess.SrcPort)
	s.sessMu.Lock()
	if s.sessions[key] == sess {
		delete(s.sessions, key)
	}
	s.sessMu.Unlock()

	fields := sess.attrsCopy()
	for k := range sessionReservedFields {
		delete(fields, k)
	}
	duration := time.Since(sess.Started)
	count := sess.EventCount()
	fields["src_ip"] = sess.SrcIP
	fields["src_port"] = sess.SrcPort
	fields["session_id"] = sess.ID
	fields["started_at"] = sess.Started.UTC().Format(time.RFC3339Nano)
	fields["duration_ms"] = duration.Milliseconds()
	fields["event_count"] = count
	fields["summary"] = fmt.Sprintf("Session from %s:%d ended after %s (%d events).",
		sess.SrcIP, sess.SrcPort, duration.Round(time.Millisecond), count)
	s.logEvent("session_end", fields, false)
}

// SessionFor returns the open session of the connection from ip:port, or nil.
func (s *BaseTCPService) SessionFor(ip string, port int) *Session {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	return s.sessions[sessionKey(ip, port)]
}

// SessionForConn is SessionFor for an accepted connection.
func (s *BaseTCPService) SessionForConn(c net.Conn) *Session {
	ip, port := peerOf(c)
	return s.SessionFor(ip, port)
}

// OpenSessions is the number of sessions currently open.
func (s *BaseTCPService) OpenSessions() int {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	return len(s.sessions)
}

// ListenAddr is the address the service is listening on ("" when stopped).
// With port 0 it reveals the port the kernel picked (tests).
func (s *BaseTCPService) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}
