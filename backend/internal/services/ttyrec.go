package services

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"honeypot-orchestrator/backend/internal/database"
)

// TTYMaxFrameBytes bounds the uncompressed frames kept for one recording.
// Past it the recording is marked truncated and further I/O is only counted.
const TTYMaxFrameBytes = 1 << 20

// TTYRecorder records an interactive terminal session in asciicast v2 form
// (https://docs.asciinema.org/manual/asciicast/v2/): "o" frames are what the
// attacker saw, "i" frames every byte they typed, including backspaces and
// keys later deleted, "r" frames terminal resizes. Frame times are seconds
// since the recording started, so the replay keeps the attacker's pace.
type TTYRecorder struct {
	mu        sync.Mutex
	start     time.Time
	width     int
	height    int
	term      string
	localEcho bool
	frames    bytes.Buffer
	truncated bool
	bytesIn   int64
	bytesOut  int64
	maxBytes  int
}

// NewTTYRecorder starts a recording. localEcho marks protocols where the
// client echoes typed text itself (line-mode telnet), so a player must show
// "i" frames for the replay to match the attacker's screen.
func NewTTYRecorder(width, height int, term string, localEcho bool) *TTYRecorder {
	r := &TTYRecorder{start: time.Now(), term: term, localEcho: localEcho, maxBytes: TTYMaxFrameBytes}
	r.width, r.height = clampTermSize(width, height)
	return r
}

func clampTermSize(w, h int) (int, int) {
	if w <= 0 || w > 1000 {
		w = 80
	}
	if h <= 0 || h > 1000 {
		h = 24
	}
	return w, h
}

// Input records bytes typed by the attacker.
func (r *TTYRecorder) Input(p []byte) {
	if r == nil || len(p) == 0 {
		return
	}
	r.mu.Lock()
	r.bytesIn += int64(len(p))
	r.addLocked("i", string(p))
	r.mu.Unlock()
}

// Output records bytes sent to the attacker.
func (r *TTYRecorder) Output(p []byte) {
	if r == nil || len(p) == 0 {
		return
	}
	r.mu.Lock()
	r.bytesOut += int64(len(p))
	r.addLocked("o", string(p))
	r.mu.Unlock()
}

// Resize records a terminal size change (SSH window-change).
func (r *TTYRecorder) Resize(width, height int) {
	if r == nil {
		return
	}
	width, height = clampTermSize(width, height)
	r.mu.Lock()
	r.addLocked("r", fmt.Sprintf("%dx%d", width, height))
	r.mu.Unlock()
}

// SetSize changes the initial size before anything was recorded (an SSH
// pty-req can arrive after the recorder was created).
func (r *TTYRecorder) SetSize(width, height int, term string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.frames.Len() > 0 {
		r.addLocked("r", fmt.Sprintf("%dx%d", width, height))
		return
	}
	r.width, r.height = clampTermSize(width, height)
	if term != "" {
		r.term = term
	}
}

func (r *TTYRecorder) addLocked(kind, data string) {
	if r.truncated {
		return
	}
	elapsed := time.Since(r.start).Seconds()
	line, err := json.Marshal([]interface{}{json.Number(fmt.Sprintf("%.6f", elapsed)), kind, data})
	if err != nil {
		return
	}
	if r.frames.Len()+len(line)+1 > r.maxBytes {
		r.truncated = true
		return
	}
	r.frames.Write(line)
	r.frames.WriteByte('\n')
}

// BytesIn is the number of bytes the attacker typed.
func (r *TTYRecorder) BytesIn() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bytesIn
}

// ttyCastHeader is the asciicast v2 header line. x_local_echo is an extension
// (players ignore unknown keys).
type ttyCastHeader struct {
	Version   int               `json:"version"`
	Width     int               `json:"width"`
	Height    int               `json:"height"`
	Timestamp int64             `json:"timestamp"`
	Duration  float64           `json:"duration"`
	Title     string            `json:"title,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	LocalEcho bool              `json:"x_local_echo,omitempty"`
}

// Finish closes the recording and returns it, gzip-compressed, ready to be
// stored. The recorder must not be used afterwards.
func (r *TTYRecorder) Finish(sess *Session, service string, channel int, title string) (*database.TTYRecording, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	duration := time.Since(r.start)
	hdr := ttyCastHeader{
		Version:   2,
		Width:     r.width,
		Height:    r.height,
		Timestamp: r.start.Unix(),
		Duration:  duration.Seconds(),
		Title:     title,
		LocalEcho: r.localEcho,
	}
	if r.term != "" {
		hdr.Env = map[string]string{"TERM": r.term}
	}
	head, err := json.Marshal(hdr)
	if err != nil {
		return nil, err
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(head)
	zw.Write([]byte{'\n'})
	zw.Write(r.frames.Bytes())
	if err := zw.Close(); err != nil {
		return nil, err
	}

	rec := &database.TTYRecording{
		Channel:    channel,
		Service:    service,
		StartedAt:  r.start.UTC(),
		DurationMs: duration.Milliseconds(),
		Width:      r.width,
		Height:     r.height,
		BytesIn:    r.bytesIn,
		BytesOut:   r.bytesOut,
		Truncated:  r.truncated,
		CastGz:     gz.Bytes(),
	}
	if sess != nil {
		rec.SessionID = sess.ID
		rec.SrcIP = sess.SrcIP
	}
	return rec, nil
}

// SaveRecording finishes rec and stores it when the attacker typed anything
// (a connection that only received a banner is not worth a recording).
func (s *BaseTCPService) SaveRecording(sess *Session, rec *TTYRecorder, channel int, title string) {
	if rec == nil || sess == nil || rec.BytesIn() == 0 {
		return
	}
	out, err := rec.Finish(sess, s.name, channel, title)
	if err != nil {
		return
	}
	s.logger.SaveRecording(out)
}
