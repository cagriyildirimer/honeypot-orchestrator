package logger

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"honeypot-orchestrator/backend/internal/database"
)

func TestSanitizeText(t *testing.T) {
	cases := map[string]string{
		"plain":            "plain",
		"türkçe ✓":         "türkçe ✓",
		"a\x00b":           `a\x00b`,
		"\xff\xfb\x1froot": `\xff\xfb` + "\x1froot", // Telnet IAC WILL NAWS + username; 0x1f is valid UTF-8
		"bad\xc3":          `bad\xc3`,
	}
	for in, want := range cases {
		got := sanitizeText(in)
		if got != want {
			t.Errorf("sanitizeText(%q) = %q, want %q", in, got, want)
		}
		if !utf8.ValidString(got) || strings.ContainsRune(got, 0) {
			t.Errorf("sanitizeText(%q) still unsafe: %q", in, got)
		}
	}
}

func TestLogProducesPostgresSafeEvent(t *testing.T) {
	el := &EventLogger{queue: make(chan *database.Event, 1)}
	el.Log(map[string]interface{}{
		"service":    "telnet_linux",
		"event_type": "login_attempt",
		"src_ip":     "203.0.113.9",
		"src_port":   4444,
		"username":   "\xff\xfd\x18root",
		"password":   "pa\x00ss",
		"summary":    "Telnet login attempt for \xff\xfd\x18root",
		"nested":     map[string]interface{}{"k\x00": []interface{}{"x\x00", 1}},
		"list":       []string{"ok", "\xc3"},
	})
	evt := <-el.queue

	if !utf8.ValidString(*evt.Summary) || strings.ContainsRune(*evt.Summary, 0) {
		t.Fatalf("summary not sanitized: %q", *evt.Summary)
	}
	// Postgres JSONB rejects the \u0000 escape; encoding/json would emit it for NUL.
	if bytes.Contains(evt.Details, []byte(`\u0000`)) {
		t.Fatalf("details still contain \\u0000: %s", evt.Details)
	}
	if !utf8.Valid(evt.Details) || bytes.Contains(evt.Details, []byte(`�`)) {
		t.Fatalf("details lost raw bytes or are invalid UTF-8: %s", evt.Details)
	}
	if !bytes.Contains(evt.Details, []byte(`pa\\x00ss`)) {
		t.Fatalf("expected NUL to be preserved as \\x00 marker: %s", evt.Details)
	}
	if evt.SrcPort == nil || *evt.SrcPort != 4444 {
		t.Fatalf("src_port lost: %v", evt.SrcPort)
	}
}

type fakeInserter struct {
	batchErr  error
	bad       string
	inserted  []string
	batchSeen int
}

func (f *fakeInserter) InsertEventsBatch(_ context.Context, evts []*database.Event) error {
	f.batchSeen = len(evts)
	return f.batchErr
}

func (f *fakeInserter) InsertEvent(_ context.Context, evt *database.Event) error {
	if evt.EventType == f.bad {
		return errors.New("row rejected")
	}
	f.inserted = append(f.inserted, evt.EventType)
	return nil
}

func TestWriteBatchFallsBackToSingleInserts(t *testing.T) {
	batch := []*database.Event{{EventType: "a"}, {EventType: "poison"}, {EventType: "c"}}

	ok := &fakeInserter{}
	if w, d := writeBatchWithFallback(ok, batch); w != 3 || d != 0 || len(ok.inserted) != 0 {
		t.Fatalf("happy path should use COPY only: written=%d dropped=%d single=%v", w, d, ok.inserted)
	}

	f := &fakeInserter{batchErr: errors.New("copy failed"), bad: "poison"}
	w, d := writeBatchWithFallback(f, batch)
	if w != 2 || d != 1 {
		t.Fatalf("expected 2 written / 1 dropped, got %d / %d", w, d)
	}
	if strings.Join(f.inserted, ",") != "a,c" {
		t.Fatalf("unexpected single inserts: %v", f.inserted)
	}
}
