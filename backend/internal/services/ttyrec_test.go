package services

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func decodeCast(t *testing.T, gz []byte) (map[string]interface{}, [][]interface{}) {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var hdr map[string]interface{}
	if err := json.Unmarshal([]byte(lines[0]), &hdr); err != nil {
		t.Fatalf("bad header %q: %v", lines[0], err)
	}
	var frames [][]interface{}
	for _, l := range lines[1:] {
		var f []interface{}
		if err := json.Unmarshal([]byte(l), &f); err != nil {
			t.Fatalf("bad frame %q: %v", l, err)
		}
		frames = append(frames, f)
	}
	return hdr, frames
}

func TestTTYRecorderAsciicast(t *testing.T) {
	r := NewTTYRecorder(0, 0, "", false)
	r.SetSize(120, 40, "xterm-256color")
	r.Output([]byte("$ "))
	r.Input([]byte("lss\x7f"))
	r.Resize(100, 30)
	r.Input([]byte("\r"))

	sess := &Session{ID: "0123456789abcdef0123", SrcIP: "203.0.113.7"}
	rec, err := r.Finish(sess, "ssh_linux", 1, "ssh shell")
	if err != nil {
		t.Fatal(err)
	}
	if rec.SessionID != sess.ID || rec.SrcIP != sess.SrcIP || rec.Channel != 1 || rec.BytesIn != 5 || rec.BytesOut != 2 || rec.Truncated {
		t.Fatalf("unexpected meta %+v", rec)
	}
	hdr, frames := decodeCast(t, rec.CastGz)
	if hdr["version"].(float64) != 2 || hdr["width"].(float64) != 120 || hdr["height"].(float64) != 40 {
		t.Fatalf("header %v", hdr)
	}
	if hdr["env"].(map[string]interface{})["TERM"] != "xterm-256color" {
		t.Fatalf("term lost: %v", hdr)
	}
	want := []string{"o:$ ", "i:lss\x7f", "r:100x30", "i:\r"}
	if len(frames) != len(want) {
		t.Fatalf("frames %v", frames)
	}
	prev := -1.0
	for i, f := range frames {
		if got := f[1].(string) + ":" + f[2].(string); got != want[i] {
			t.Fatalf("frame %d = %q want %q", i, got, want[i])
		}
		if ts := f[0].(float64); ts < prev {
			t.Fatal("frame times go backwards")
		} else {
			prev = ts
		}
	}
}

func TestTTYRecorderTruncates(t *testing.T) {
	r := NewTTYRecorder(80, 24, "", true)
	r.maxBytes = 200
	for i := 0; i < 50; i++ {
		r.Input([]byte("AAAAAAAAAAAAAAAA"))
	}
	rec, err := r.Finish(nil, "telnet_linux", 0, "telnet")
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Truncated || rec.BytesIn != 800 {
		t.Fatalf("want truncated with 800 bytes counted, got %+v", rec)
	}
	hdr, frames := decodeCast(t, rec.CastGz)
	if len(frames) == 0 || len(frames) >= 50 {
		t.Fatalf("frames not bounded: %d", len(frames))
	}
	if hdr["x_local_echo"] != true {
		t.Fatalf("local echo flag missing: %v", hdr)
	}
}
