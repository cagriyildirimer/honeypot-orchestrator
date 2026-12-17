package sandbox

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const sandboxLabel = "honeypot.sandbox"

// BrokerConfig holds the limits of every sandbox. All of them are hard
// limits enforced by Docker or by the broker's watchdog.
type BrokerConfig struct {
	Listen      string
	Token       string
	Socket      string
	Image       string
	Runtime     string // e.g. runsc (gVisor); empty = Docker default
	MaxSessions int
	MemoryMB    int64
	CPUs        float64
	Pids        int64
	DiskMB      int64
	Idle        time.Duration
	MaxDuration time.Duration
	// Sessions from one attacker IP share a box (a second SSH window sees
	// the same files). The box is kept Grace after its last session and is
	// not joined any more after Lifetime.
	PerIPSessions int
	Grace         time.Duration
	Lifetime      time.Duration
}

func envInt(key string, def int64) int64 {
	if v, err := strconv.ParseInt(os.Getenv(key), 10, 64); err == nil && v > 0 {
		return v
	}
	return def
}

func envDur(key string, def time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(key)); err == nil && v > 0 {
		return v
	}
	return def
}

// BrokerConfigFromEnv reads HONEYPOT_SANDBOX_* variables.
func BrokerConfigFromEnv() BrokerConfig {
	cpus := 0.5
	if v, err := strconv.ParseFloat(os.Getenv("HONEYPOT_SANDBOX_CPUS"), 64); err == nil && v > 0 && v <= 4 {
		cpus = v
	}
	c := BrokerConfig{
		Listen:      os.Getenv("HONEYPOT_SANDBOX_LISTEN"),
		Token:       os.Getenv("HONEYPOT_SANDBOX_TOKEN"),
		Socket:      os.Getenv("HONEYPOT_SANDBOX_DOCKER_SOCKET"),
		Image:       os.Getenv("HONEYPOT_SANDBOX_IMAGE"),
		Runtime:     os.Getenv("HONEYPOT_SANDBOX_RUNTIME"),
		MaxSessions: int(envInt("HONEYPOT_SANDBOX_MAX", 3)),
		MemoryMB:    envInt("HONEYPOT_SANDBOX_MEMORY_MB", 256),
		CPUs:        cpus,
		Pids:        envInt("HONEYPOT_SANDBOX_PIDS", 128),
		DiskMB:      envInt("HONEYPOT_SANDBOX_DISK_MB", 200),
		Idle:        envDur("HONEYPOT_SANDBOX_IDLE", 10*time.Minute),
		MaxDuration: envDur("HONEYPOT_SANDBOX_MAX_DURATION", 30*time.Minute),

		PerIPSessions: int(envInt("HONEYPOT_SANDBOX_PER_IP", 3)),
		Grace:         envDur("HONEYPOT_SANDBOX_GRACE", 2*time.Minute),
		Lifetime:      envDur("HONEYPOT_SANDBOX_LIFETIME", 2*time.Hour),
	}
	if c.Listen == "" {
		c.Listen = ":7022"
	}
	if c.Socket == "" {
		c.Socket = "/var/run/docker.sock"
	}
	if c.Image == "" {
		c.Image = "honeypot-sandbox:latest"
	}
	return c
}

// Broker accepts sandbox sessions from decoy nodes.
type Broker struct {
	cfg    BrokerConfig
	docker *Docker

	mu    sync.Mutex
	boxes map[string]*box // by attacker IP
}

// box is one container, shared by the sessions of one attacker IP.
type box struct {
	ip      string
	ready   chan struct{} // closed when created (or failed)
	err     error
	id      string
	created time.Time

	// guarded by Broker.mu
	refs      int
	idleSince time.Time

	// what earlier sessions already reported
	repMu    sync.Mutex
	reported map[string]string // path -> kind
	returned map[string]int64  // path -> size of the file sent
}

func NewBroker(cfg BrokerConfig) (*Broker, error) {
	if len(cfg.Token) < 24 {
		return nil, errors.New("HONEYPOT_SANDBOX_TOKEN must be at least 24 characters")
	}
	return &Broker{cfg: cfg, docker: NewDocker(cfg.Socket), boxes: map[string]*box{}}, nil
}

// Run serves until ctx ends. Leftover sandboxes from a previous run are
// removed first.
func (b *Broker) Run(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	if err := b.docker.imageExists(cctx, b.cfg.Image); err != nil {
		log.Printf("[SANDBOX] image %s not available (%v); sessions will fall back to the emulated shell until it is built\n", b.cfg.Image, err)
	}
	if ids, err := b.docker.listSandboxes(cctx); err == nil {
		for _, id := range ids {
			_ = b.docker.removeContainer(cctx, id)
		}
		if len(ids) > 0 {
			log.Printf("[SANDBOX] removed %d leftover sandbox containers\n", len(ids))
		}
	} else {
		log.Printf("[SANDBOX] cannot reach Docker at %s: %v\n", b.cfg.Socket, err)
	}
	cancel()

	ln, err := net.Listen("tcp", b.cfg.Listen)
	if err != nil {
		return err
	}
	log.Printf("[SANDBOX] broker listening on %s (image %s, max %d boxes)\n", b.cfg.Listen, b.cfg.Image, b.cfg.MaxSessions)
	go func() { <-ctx.Done(); ln.Close() }()
	go b.janitor(ctx)
	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				wg.Wait()
				b.removeAll()
				return nil
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			b.handle(ctx, conn)
		}()
	}
}

var errBusy = errors.New("busy")

// acquire returns the attacker's box, creating it on first use. It refuses
// when the box is full or too old, or when no new box may be created.
func (b *Broker) acquire(ctx context.Context, req *Request) (*box, error) {
	b.mu.Lock()
	bx, ok := b.boxes[req.SrcIP]
	switch {
	case ok && (bx.refs >= b.cfg.PerIPSessions || (!bx.created.IsZero() && time.Since(bx.created) > b.cfg.Lifetime)):
		b.mu.Unlock()
		return nil, errBusy
	case ok:
		bx.refs++
	case len(b.boxes) >= b.cfg.MaxSessions:
		b.mu.Unlock()
		return nil, errBusy
	default:
		bx = &box{ip: req.SrcIP, ready: make(chan struct{}), refs: 1,
			reported: map[string]string{}, returned: map[string]int64{}}
		b.boxes[req.SrcIP] = bx
		b.mu.Unlock()
		bx.id, bx.err = b.createBox(ctx, req)
		bx.created = time.Now()
		close(bx.ready)
		if bx.err != nil {
			b.mu.Lock()
			delete(b.boxes, req.SrcIP)
			b.mu.Unlock()
			return nil, bx.err
		}
		log.Printf("[SANDBOX] new box %s for %s\n", bx.id[:12], req.SrcIP)
		return bx, nil
	}
	b.mu.Unlock()
	<-bx.ready
	if bx.err != nil {
		b.release(bx)
		return nil, bx.err
	}
	return bx, nil
}

func (b *Broker) release(bx *box) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if bx.refs--; bx.refs <= 0 {
		bx.idleSince = time.Now()
	}
}

// janitor deletes boxes whose last session ended Grace ago.
func (b *Broker) janitor(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var drop []*box
		b.mu.Lock()
		for ip, bx := range b.boxes {
			if bx.refs <= 0 && bx.id != "" && time.Since(bx.idleSince) > b.cfg.Grace {
				drop = append(drop, bx)
				delete(b.boxes, ip)
			}
		}
		b.mu.Unlock()
		for _, bx := range drop {
			b.removeBox(bx)
		}
	}
}

func (b *Broker) removeBox(bx *box) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := b.docker.removeContainer(ctx, bx.id); err != nil {
		log.Printf("[SANDBOX] remove %s failed: %v\n", bx.id[:12], err)
		return
	}
	log.Printf("[SANDBOX] box %s for %s deleted\n", bx.id[:12], bx.ip)
}

func (b *Broker) removeAll() {
	b.mu.Lock()
	all := b.boxes
	b.boxes = map[string]*box{}
	b.mu.Unlock()
	for _, bx := range all {
		if bx.id != "" {
			b.removeBox(bx)
		}
	}
}

// frameConn serialises frame writes from several goroutines.
type frameConn struct {
	mu sync.Mutex
	w  io.Writer
}

func (f *frameConn) send(t byte, p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return WriteFrame(f.w, t, p)
}

func (f *frameConn) sendJSON(t byte, v interface{}) error {
	buf, _ := json.Marshal(v)
	return f.send(t, buf)
}

// readRequest reads the single JSON request line.
func readRequest(r *bufio.Reader) (*Request, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > maxRequestLine {
			return nil, errors.New("request too long")
		}
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		return nil, err
	}
	return &req, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (b *Broker) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(conn, 64*1024)
	req, err := readRequest(br)
	if err != nil {
		return
	}
	fc := &frameConn{w: conn}
	if subtle.ConstantTimeCompare([]byte(req.Token), []byte(b.cfg.Token)) != 1 {
		log.Printf("[SANDBOX] rejected connection from %s: bad token\n", conn.RemoteAddr())
		return
	}
	if err := req.Validate(); err != nil {
		_ = fc.sendJSON(FrameStatus, Status{Reason: "invalid: " + err.Error()})
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	bx, err := b.acquire(ctx, req)
	if err != nil {
		reason := "busy"
		if !errors.Is(err, errBusy) {
			log.Printf("[SANDBOX] box for %s failed: %v\n", req.SrcIP, err)
			reason = "create_failed"
		}
		_ = fc.sendJSON(FrameStatus, Status{Reason: reason})
		return
	}
	defer b.release(bx)

	s := &brokerSession{b: b, req: req, fc: fc, conn: conn, in: br, box: bx, id: bx.id}
	s.run(ctx)
}

type brokerSession struct {
	b    *Broker
	req  *Request
	fc   *frameConn
	conn net.Conn
	in   *bufio.Reader

	box    *box
	id     string
	execID string
	stream *hijacked

	mu        sync.Mutex
	lastInput time.Time
	reason    string
}

func (s *brokerSession) stop(reason string) {
	s.mu.Lock()
	if s.reason == "" {
		s.reason = reason
	}
	s.mu.Unlock()
	if s.stream != nil {
		s.stream.Close()
	}
}

// createBox creates and starts the container and places the bait files.
func (b *Broker) createBox(ctx context.Context, req *Request) (string, error) {
	cfg := b.cfg
	d := b.docker
	setupCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	name := "hp-sbx-" + randomHex(6)
	spec := containerCreate{
		Image:    cfg.Image,
		Hostname: req.Hostname,
		// PID 1 only waits and reaps (sandbox/init.go).
		Cmd:             []string{"/sbin/init"},
		Labels:          map[string]string{sandboxLabel: "1", sandboxLabel + ".src_ip": req.SrcIP},
		NetworkDisabled: true,
		StopTimeout:     1,
		HostConfig: hostConfig{
			NetworkMode: "none",
			CapDrop:     []string{"ALL"},
			SecurityOpt: []string{"no-new-privileges:true"},
			PidsLimit:   cfg.Pids,
			Memory:      cfg.MemoryMB << 20,
			MemorySwap:  cfg.MemoryMB << 20,
			NanoCpus:    int64(cfg.CPUs * 1e9),
			Ulimits:     []ulimit{{Name: "nofile", Soft: 1024, Hard: 1024}, {Name: "fsize", Soft: 64 << 20, Hard: 64 << 20}},
			Runtime:     cfg.Runtime,
			// The container's own stdout is never used; keep it off the host disk.
			LogConfig: map[string]string{"Type": "none"},
			IpcMode:   "private",
		},
	}
	id, err := d.createContainer(setupCtx, name, spec)
	if err != nil {
		return "", fmt.Errorf("create: %w", err)
	}
	fail := func(err error) (string, error) {
		rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer rcancel()
		_ = d.removeContainer(rctx, id)
		return "", err
	}
	if err := d.startContainer(setupCtx, id); err != nil {
		return fail(fmt.Errorf("start: %w", err))
	}
	if len(req.Files) > 0 {
		if err := d.putFiles(setupCtx, id, req.Files); err != nil {
			log.Printf("[SANDBOX] placing files failed: %v\n", err)
		}
	}
	return id, nil
}

func (s *brokerSession) run(ctx context.Context) {
	d := s.b.docker
	setupCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	id := s.id
	var err error

	home := Home(s.req.User)
	term := s.req.Term
	if term == "" {
		term = "xterm-256color"
	}
	ex := execCreate{
		AttachStdin: true, AttachStdout: true, AttachStderr: true,
		Tty:        s.req.TTY,
		User:       s.req.User,
		WorkingDir: home,
		Env: []string{"HOME=" + home, "USER=" + s.req.User, "LOGNAME=" + s.req.User, "SHELL=/bin/bash",
			"TERM=" + term, "LANG=C.UTF-8", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
	}
	if s.req.Command == "" {
		ex.Cmd = []string{"/bin/bash", "-l"}
	} else {
		ex.Cmd = []string{"/bin/bash", "-c", s.req.Command}
	}
	s.execID, err = d.createExec(setupCtx, id, ex)
	if err == nil {
		s.stream, err = d.startExec(setupCtx, s.execID, s.req.TTY)
	}
	if err != nil {
		log.Printf("[SANDBOX] exec failed: %v\n", err)
		_ = s.fc.sendJSON(FrameStatus, Status{Reason: "exec_failed"})
		return
	}
	if s.req.TTY {
		_ = d.resizeExec(setupCtx, s.execID, Clamp(s.req.Cols, 10, 1000, 80), Clamp(s.req.Rows, 5, 500, 24))
	}
	log.Printf("[SANDBOX] session %s for %s as %s in box %s\n", s.req.SessionID, s.req.SrcIP, s.req.User, id[:12])
	if err := s.fc.sendJSON(FrameStatus, Status{OK: true, Container: id[:12]}); err != nil {
		s.stream.Close()
		return
	}

	s.lastInput = time.Now()
	done := make(chan struct{})
	go s.pumpInput(ctx, done)
	go s.watchdog(ctx, done)
	s.pumpOutput()
	close(done)
	s.stream.Close()

	code := s.exitCode()
	s.mu.Lock()
	reason := s.reason
	s.mu.Unlock()
	_ = s.fc.sendJSON(FrameExit, Exit{Code: code, Reason: reason})

	s.report()
	log.Printf("[SANDBOX] session %s ended (exit %d %s)\n", s.req.SessionID, code, reason)
}

// pumpInput forwards client frames to the shell.
func (s *brokerSession) pumpInput(ctx context.Context, done <-chan struct{}) {
	for {
		t, p, err := ReadFrame(s.in)
		if err != nil {
			s.stop("client_closed")
			return
		}
		select {
		case <-done:
			return
		default:
		}
		switch t {
		case FrameData:
			s.mu.Lock()
			s.lastInput = time.Now()
			s.mu.Unlock()
			if _, err := s.stream.Write(p); err != nil {
				return
			}
		case FrameResize:
			if cols, rows, ok := DecodeResize(p); ok && s.req.TTY {
				rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				_ = s.b.docker.resizeExec(rctx, s.execID, cols, rows)
				cancel()
			}
		case FrameEOF:
			_ = s.stream.CloseWrite()
		}
	}
}

// pumpOutput forwards the shell's output until it ends.
func (s *brokerSession) pumpOutput() {
	if s.req.TTY {
		buf := make([]byte, 32*1024)
		for {
			n, err := s.stream.Read(buf)
			if n > 0 {
				if s.fc.send(FrameStdout, buf[:n]) != nil {
					s.stop("client_closed")
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	// Without a TTY Docker multiplexes stdout and stderr: an 8-byte header
	// (stream, 0, 0, 0, big-endian length) precedes each chunk.
	var h [8]byte
	for {
		if _, err := io.ReadFull(s.stream, h[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(h[4:])
		t := FrameStdout
		if h[0] == 2 {
			t = FrameStderr
		}
		for n > 0 {
			chunk := n
			if chunk > maxFrame {
				chunk = maxFrame
			}
			p := make([]byte, chunk)
			if _, err := io.ReadFull(s.stream, p); err != nil {
				return
			}
			if s.fc.send(t, p) != nil {
				s.stop("client_closed")
				return
			}
			n -= chunk
		}
	}
}

// watchdog enforces the idle timeout, the maximum duration and the disk quota.
func (s *brokerSession) watchdog(ctx context.Context, done <-chan struct{}) {
	start := time.Now()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			s.stop("broker_shutdown")
			return
		case <-t.C:
		}
		s.mu.Lock()
		idle := time.Since(s.lastInput)
		s.mu.Unlock()
		switch {
		case idle > s.b.cfg.Idle:
			s.stop("idle_timeout")
			return
		case time.Since(start) > s.b.cfg.MaxDuration:
			s.stop("max_duration")
			return
		}
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		size, err := s.b.docker.sizeRw(qctx, s.id)
		cancel()
		if err == nil && size > s.b.cfg.DiskMB<<20 {
			s.stop("disk_limit")
			return
		}
	}
}

func (s *brokerSession) exitCode() int {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := 0; i < 10; i++ {
		code, running, err := s.b.docker.execExitCode(ctx, s.execID)
		if err != nil {
			return 255
		}
		if !running {
			return code
		}
		time.Sleep(200 * time.Millisecond)
	}
	return 255 // still running: the session was cut
}

// ignoredPrefixes are pseudo or runtime paths whose changes say nothing
// about the attacker.
var ignoredPrefixes = []string{"/proc", "/sys", "/dev", "/run", "/var/cache/debconf"}

func ignoredPath(p string) bool {
	for _, pre := range ignoredPrefixes {
		if p == pre || strings.HasPrefix(p, pre+"/") {
			return true
		}
	}
	return false
}

const (
	maxReportChanges = 500
	maxReturnedFiles = 20
	maxReturnedBytes = 10 << 20
)

// report sends the filesystem changes and returns new or changed files.
func (s *brokerSession) report() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	d := s.b.docker
	changes, err := d.changes(ctx, s.id)
	if err != nil {
		return
	}
	injected := map[string]int{}
	for _, f := range s.req.Files {
		injected[f.Path] = len(f.Content)
	}
	rep := FSReport{}
	var candidates []string
	changes = dropParentDirs(changes, s.req.Files)
	bx := s.box
	bx.repMu.Lock()
	defer bx.repMu.Unlock()
	for _, c := range changes {
		if ignoredPath(c.Path) {
			continue
		}
		if size, ok := injected[c.Path]; ok {
			// Bait we placed: only interesting once the attacker changed it.
			if st, err := d.statPath(ctx, s.id, c.Path); err != nil || st.Size == int64(size) {
				continue
			}
		}
		// Files are re-checked every session (the returned sizes dedupe
		// them); the change list reports each path once per box.
		if c.Kind != "deleted" {
			candidates = append(candidates, c.Path)
		}
		if bx.reported[c.Path] == c.Kind {
			continue
		}
		bx.reported[c.Path] = c.Kind
		if len(rep.Changes) < maxReportChanges {
			rep.Changes = append(rep.Changes, c)
		} else {
			rep.Truncated = true
		}
	}
	sort.Strings(candidates)

	type file struct {
		path string
		data []byte
	}
	var files []file
	total := 0
	for _, p := range candidates {
		st, err := d.statPath(ctx, s.id, p)
		if err != nil || st.Mode&modeTypeAll != 0 || st.Size == 0 {
			continue // directory, link, device or empty
		}
		if prev, ok := bx.returned[p]; ok && prev == st.Size {
			continue // already returned by an earlier session
		}
		if st.Size > MaxCapturedFile || len(files) >= maxReturnedFiles || total+int(st.Size) > maxReturnedBytes {
			rep.Skipped = append(rep.Skipped, fmt.Sprintf("%s (%d bytes)", p, st.Size))
			continue
		}
		data, err := d.readFile(ctx, s.id, p, MaxCapturedFile)
		if err != nil {
			continue
		}
		files = append(files, file{p, data})
		total += len(data)
		bx.returned[p] = st.Size
	}
	if s.fc.sendJSON(FrameFSReport, rep) != nil {
		return
	}
	for _, f := range files {
		if s.fc.send(FrameFile, EncodeFile(f.path, f.data)) != nil {
			return
		}
	}
}

// dropParentDirs removes "modified" entries for directories that only
// changed because something inside them did (listed on its own) or because
// the broker placed a bait file there.
func dropParentDirs(changes []Change, placed []File) []Change {
	var inner []string
	for _, c := range changes {
		inner = append(inner, c.Path)
	}
	for _, f := range placed {
		inner = append(inner, f.Path)
	}
	out := changes[:0:0]
	for _, c := range changes {
		if c.Kind == "modified" {
			parent := false
			for _, p := range inner {
				if strings.HasPrefix(p, c.Path+"/") {
					parent = true
					break
				}
			}
			if parent {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}
