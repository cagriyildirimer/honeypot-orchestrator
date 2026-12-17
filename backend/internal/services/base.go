package services

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"honeypot-orchestrator/backend/internal/defense"
	"honeypot-orchestrator/backend/internal/logger"
	"honeypot-orchestrator/backend/internal/profiles"
)

var Registry = make(map[string]func(name, host string, port int, el *logger.EventLogger, ds *defense.DefenseSystem, prof *profiles.HoneypotProfile) HoneypotService)

type HoneypotService interface {
	Name() string
	Port() int
	Proto() string
	Start(ctx context.Context) error
	Stop() error
	IsRunning() bool
	PortNameHost() string
}

// ---------------------------------------------------------------------------
// Tunables (environment)
// ---------------------------------------------------------------------------

const (
	defaultMaxConns          = 2048
	defaultMaxConnsPerIP     = 64
	defaultTarpitMaxPerIP    = 4
	defaultUDPWorkers        = 16
	defaultUDPQueue          = 1024
	defaultUDPRatePerSource  = 20
	defaultUDPBurstPerSource = 40

	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = 1 * time.Second

	// limitLogInterval bounds how often a service writes a conn_limited
	// event; suppressed occurrences are reported in the next event.
	limitLogInterval = 5 * time.Second

	// udpSourceIdle is how long an idle per-source bucket is kept.
	udpSourceIdle = 30 * time.Second
	// udpMaxSources caps the per-source bucket table (spoofed floods).
	udpMaxSources = 100000
)

// udpDropReportInterval is a variable so tests can shorten it.
var udpDropReportInterval = 60 * time.Second

func envInt(name string, def int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		log.Printf("[SERVICES] ignoring invalid %s=%q, using %d\n", name, v, def)
		return def
	}
	return n
}

// ---------------------------------------------------------------------------
// Panic handling
// ---------------------------------------------------------------------------

// panicEventFields builds the event recorded when a handler panics. The
// stack goes to the process log only; the event keeps a short message.
func panicEventFields(r interface{}, srcIP string, srcPort int) map[string]interface{} {
	msg := fmt.Sprint(r)
	if len(msg) > 512 {
		msg = msg[:512]
	}
	fields := map[string]interface{}{
		"error":   msg,
		"summary": "Handler panic recovered; connection dropped.",
	}
	if srcIP != "" {
		fields["src_ip"] = srcIP
		fields["src_port"] = srcPort
	}
	return fields
}

// ---------------------------------------------------------------------------
// Profile holder (S-03)
// ---------------------------------------------------------------------------

// ProfileHolder stores the active profile of a service. SetProfile is called
// by the orchestrator while connection handlers are reading it, so every
// access goes through an atomic pointer. The zero value is ready to use.
type ProfileHolder struct {
	p atomic.Pointer[profiles.HoneypotProfile]
}

// Load returns the current profile, falling back to the empty profile so
// handlers never dereference nil.
func (h *ProfileHolder) Load() *profiles.HoneypotProfile {
	if p := h.p.Load(); p != nil {
		return p
	}
	return profiles.GetProfile("empty")
}

// Store replaces the current profile. A nil profile is ignored.
func (h *ProfileHolder) Store(p *profiles.HoneypotProfile) {
	if p != nil {
		h.p.Store(p)
	}
}

// ---------------------------------------------------------------------------
// Connection limiter (K-02 / D-01 / M-05)
// ---------------------------------------------------------------------------

// connLimiter bounds concurrently open TCP connections, globally and per
// source IP. One instance is shared by every TCP decoy in the process so the
// limit protects the process file-descriptor budget as a whole.
type connLimiter struct {
	mu       sync.Mutex
	maxTotal int
	maxPerIP int
	total    int
	perIP    map[string]int
}

func newConnLimiter(maxTotal, maxPerIP int) *connLimiter {
	return &connLimiter{maxTotal: maxTotal, maxPerIP: maxPerIP, perIP: make(map[string]int)}
}

// acquire reserves a slot for ip. It returns "" on success or the reason
// ("global" / "per_ip") the connection must be refused.
func (l *connLimiter) acquire(ip string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.maxTotal {
		return "global"
	}
	if l.perIP[ip] >= l.maxPerIP {
		return "per_ip"
	}
	l.total++
	l.perIP[ip]++
	return ""
}

func (l *connLimiter) release(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total > 0 {
		l.total--
	}
	if n := l.perIP[ip]; n <= 1 {
		delete(l.perIP, ip)
	} else {
		l.perIP[ip] = n - 1
	}
}

func (l *connLimiter) counts(ip string) (total, perIP int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.total, l.perIP[ip]
}

var (
	sharedLimitersOnce sync.Once
	sharedConnLimiter  *connLimiter
	sharedTarpitLimit  *connLimiter
)

func sharedLimiters() (*connLimiter, *connLimiter) {
	sharedLimitersOnce.Do(func() {
		maxTotal := envInt("HONEYPOT_MAX_CONNS", defaultMaxConns)
		sharedConnLimiter = newConnLimiter(maxTotal, envInt("HONEYPOT_MAX_CONNS_PER_IP", defaultMaxConnsPerIP))
		// Tarpit connections already count against the limits above; this
		// extra per-IP cap stops a banned IP from parking many sockets.
		sharedTarpitLimit = newConnLimiter(maxTotal, envInt("HONEYPOT_TARPIT_MAX_PER_IP", defaultTarpitMaxPerIP))
	})
	return sharedConnLimiter, sharedTarpitLimit
}

// limitSampler rate-limits "connection refused by limit" events.
type limitSampler struct {
	mu         sync.Mutex
	last       time.Time
	suppressed int
}

// allow reports whether an event may be written now and how many earlier
// occurrences were suppressed since the last written event.
func (s *limitSampler) allow(now time.Time) (bool, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.last.IsZero() && now.Sub(s.last) < limitLogInterval {
		s.suppressed++
		return false, 0
	}
	n := s.suppressed
	s.suppressed = 0
	s.last = now
	return true, n
}

// nextBackoff mirrors net/http's accept retry: 5ms doubling up to 1s.
func nextBackoff(prev time.Duration) time.Duration {
	if prev == 0 {
		return acceptBackoffMin
	}
	d := prev * 2
	if d > acceptBackoffMax {
		d = acceptBackoffMax
	}
	return d
}

// ---------------------------------------------------------------------------
// TCP
// ---------------------------------------------------------------------------

type BaseTCPService struct {
	name      string
	host      string
	port      int
	logger    *logger.EventLogger
	defense   *defense.DefenseSystem
	listener  net.Listener
	wg        sync.WaitGroup
	ctx       context.Context
	cancel    context.CancelFunc
	isRunning bool
	mu        sync.RWMutex
	// lifecycleMu serializes Start and Stop across the whole transition. In
	// particular, it prevents Stop from racing wg.Add and prevents a restart
	// from replacing listener/ctx while the previous accept loop is exiting.
	lifecycleMu       sync.Mutex
	tlsConfig         *tls.Config
	connectionHandler func(ctx context.Context, conn net.Conn) error
	// conns tracks open client connections so Stop can close them; without
	// this, Stop waited for every attacker session (and tarpits never end).
	conns map[net.Conn]struct{}

	// limiter / tarpitLimiter default to the process-wide instances; tests
	// may replace them before Start.
	limiter       *connLimiter
	tarpitLimiter *connLimiter
	limitSampler  limitSampler

	// sessions maps "ip:port" of each open connection to its Session, so
	// LogEvent can tag events with the session ID without every protocol
	// handler having to pass it along.
	sessMu   sync.Mutex
	sessions map[string]*Session
}

func NewBaseTCPService(
	name string,
	host string,
	port int,
	el *logger.EventLogger,
	ds *defense.DefenseSystem,
	handler func(ctx context.Context, conn net.Conn) error,
) *BaseTCPService {
	cl, tl := sharedLimiters()
	return &BaseTCPService{
		name:              name,
		host:              host,
		port:              port,
		logger:            el,
		defense:           ds,
		connectionHandler: handler,
		limiter:           cl,
		tarpitLimiter:     tl,
	}
}

func (s *BaseTCPService) Name() string {
	return s.name
}

func (s *BaseTCPService) Port() int {
	return s.port
}

func (s *BaseTCPService) Proto() string {
	return "tcp"
}

func (s *BaseTCPService) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.isRunning
}

func (s *BaseTCPService) Start(ctx context.Context) error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.mu.Lock()
	if s.isRunning {
		s.mu.Unlock()
		return nil
	}

	addr := fmt.Sprintf("%s:%d", s.host, s.port)
	var err error
	var l net.Listener

	if s.tlsConfig != nil {
		l, err = tls.Listen("tcp", addr, s.tlsConfig)
	} else {
		l, err = net.Listen("tcp", addr)
	}

	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}

	s.listener = l
	s.isRunning = true
	s.conns = make(map[net.Conn]struct{})
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.mu.Unlock()

	s.LogEvent("service_started", map[string]interface{}{
		"summary": fmt.Sprintf("%s listening.", s.name),
	})

	s.wg.Add(1)
	go s.acceptLoop()

	return nil
}

func (s *BaseTCPService) Stop() error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.mu.Lock()
	if !s.isRunning {
		s.mu.Unlock()
		return nil
	}
	s.isRunning = false
	s.cancel()
	s.listener.Close()
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()

	s.wg.Wait()

	s.LogEvent("service_stopped", map[string]interface{}{
		"summary": fmt.Sprintf("%s stopped.", s.name),
	})

	return nil
}

func peerOf(c net.Conn) (string, int) {
	if c == nil || c.RemoteAddr() == nil {
		return "", 0
	}
	if tcpAddr, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return tcpAddr.IP.String(), tcpAddr.Port
	}
	host, portStr, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String(), 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func (s *BaseTCPService) acceptLoop() {
	defer s.wg.Done()

	var backoff time.Duration
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// EMFILE/ENFILE and friends: back off instead of spinning.
			backoff = nextBackoff(backoff)
			log.Printf("[%s] Accept error: %v; retrying in %v\n", s.name, err, backoff)
			t := time.NewTimer(backoff)
			select {
			case <-s.ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			continue
		}
		backoff = 0

		peerIP, peerPort := peerOf(conn)
		if reason := s.limiter.acquire(peerIP); reason != "" {
			conn.Close()
			s.logLimited(peerIP, peerPort, reason)
			continue
		}

		if !s.trackConn(conn) {
			s.limiter.release(peerIP)
			conn.Close()
			return
		}
		s.wg.Add(1)
		go func(c net.Conn, ip string, port int) {
			defer s.wg.Done()
			defer s.limiter.release(ip)
			defer s.untrackConn(c)
			sess := s.openSession(ip, port)
			defer s.closeSession(sess)
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[%s] Panic recovered in connection handler for %s:%d: %v\n%s", s.name, ip, port, r, debug.Stack())
					s.LogEvent("handler_panic", panicEventFields(r, ip, port))
				}
			}()
			s.handleConnection(c)
		}(conn, peerIP, peerPort)
	}
}

func (s *BaseTCPService) logLimited(peerIP string, peerPort int, reason string) {
	ok, suppressed := s.limitSampler.allow(time.Now())
	if !ok {
		return
	}
	s.LogEvent("conn_limited", map[string]interface{}{
		"src_ip":     peerIP,
		"src_port":   peerPort,
		"reason":     reason,
		"suppressed": suppressed,
		"summary":    fmt.Sprintf("Connection from %s refused: %s connection limit reached.", peerIP, reason),
	})
}

// trackConn registers an accepted connection; it reports false when the
// service is already stopping, in which case the caller must close it.
func (s *BaseTCPService) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isRunning {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *BaseTCPService) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	c.Close()
}

func (s *BaseTCPService) handleConnection(conn net.Conn) {
	// Note: We do not defer conn.Close() here directly anymore, as tarpitConnection manages its own lifecycle.
	// We only close it in the normal path or error branches.

	remoteAddr := conn.RemoteAddr()
	tcpAddr, ok := remoteAddr.(*net.TCPAddr)
	if !ok {
		conn.Close()
		return
	}
	peerIP := tcpAddr.IP.String()
	peerPort := tcpAddr.Port

	if s.defense != nil && s.defense.IsBlacklisted(peerIP) {
		if s.tarpitLimiter.acquire(peerIP) != "" {
			conn.Close()
			return
		}
		defer s.tarpitLimiter.release(peerIP)
		s.tarpitConnection(conn, peerIP, peerPort)
		return
	}

	defer conn.Close()

	// Note: Individual service handlers manage their own read/write deadlines
	// since interactive protocols like SSH and SMB need longer sessions.
	if err := s.connectionHandler(s.ctx, conn); err != nil {
		select {
		case <-s.ctx.Done():
			return
		default:
			s.LogEvent("connection_error", map[string]interface{}{
				"src_ip":   peerIP,
				"src_port": peerPort,
				"error":    err.Error(),
			})
		}
	}
}

func (s *BaseTCPService) tarpitConnection(conn net.Conn, peerIP string, peerPort int) {
	defer conn.Close()

	s.LogEvent("tarpit_hooked", map[string]interface{}{
		"src_ip":   peerIP,
		"src_port": peerPort,
		"summary":  fmt.Sprintf("Blacklisted attacker %s trapped in TCP Tarpit.", peerIP),
	})

	buffer := make([]byte, 128)
	for {
		if s.ctx.Err() != nil {
			break
		}
		// Set a long read deadline
		conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		_, err := conn.Read(buffer)
		if err != nil {
			// If client connection is still open but timeout, send dummy bytes to keep it alive
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				_, err = conn.Write([]byte("\r\n"))
				if err != nil {
					break
				}
				continue
			}
			break
		}
		// Slow down response to a crawl to trap their socket threads; stop
		// waiting as soon as the service shuts down.
		select {
		case <-s.ctx.Done():
		case <-time.After(15 * time.Second):
		}
		if s.ctx.Err() != nil {
			break
		}
		conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err = conn.Write([]byte("\r\n"))
		if err != nil {
			break
		}
	}

	s.LogEvent("tarpit_released", map[string]interface{}{
		"src_ip":   peerIP,
		"src_port": peerPort,
		"summary":  fmt.Sprintf("Attacker %s connection closed, released from Tarpit.", peerIP),
	})
}

// LogEvent logs an event of this service. When the event names the peer
// (src_ip and src_port) of an open connection, it is tagged with that
// connection's session ID.
func (s *BaseTCPService) LogEvent(eventType string, fields map[string]interface{}) {
	s.logEvent(eventType, fields, true)
}

func (s *BaseTCPService) logEvent(eventType string, fields map[string]interface{}, attachSession bool) {
	payload := map[string]interface{}{
		"service":    s.name,
		"event_type": eventType,
	}
	for k, v := range fields {
		payload[k] = v
	}
	if attachSession {
		if _, has := payload["session_id"]; !has {
			ip, _ := fields["src_ip"].(string)
			port, _ := fields["src_port"].(int)
			if ip != "" && port != 0 {
				if sess := s.SessionFor(ip, port); sess != nil {
					payload["session_id"] = sess.ID
					sess.events.Add(1)
				}
			}
		}
	}
	s.logger.Log(payload)

	// Only completed TCP handshakes reach here, so the source is not spoofed.
	if s.defense != nil {
		if ip, ok := fields["src_ip"].(string); ok && ip != "" {
			s.defense.RecordSuspiciousEvent(ip, eventType)
		}
	}
}

// ---------------------------------------------------------------------------
// UDP (D-03 / M-06)
// ---------------------------------------------------------------------------

// udpRateLimiter is a per-source token bucket. UDP sources are spoofable, so
// the table is bounded and idle entries are pruned.
type udpRateLimiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	maxSrc  int
	idle    time.Duration
	buckets map[string]*udpBucket
	lastGC  time.Time
}

type udpBucket struct {
	tokens float64
	last   time.Time
}

func newUDPRateLimiter(rate, burst, maxSources int) *udpRateLimiter {
	return &udpRateLimiter{
		rate:    float64(rate),
		burst:   float64(burst),
		maxSrc:  maxSources,
		idle:    udpSourceIdle,
		buckets: make(map[string]*udpBucket),
	}
}

// allow consumes one token for src at time now.
func (r *udpRateLimiter) allow(src string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	b, ok := r.buckets[src]
	if !ok {
		if len(r.buckets) >= r.maxSrc || now.Sub(r.lastGC) > r.idle {
			r.gc(now)
		}
		if len(r.buckets) >= r.maxSrc {
			// Table full of active (likely spoofed) sources: refuse new
			// ones instead of growing without bound.
			return false
		}
		b = &udpBucket{tokens: r.burst, last: now}
		r.buckets[src] = b
	} else {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * r.rate
			if b.tokens > r.burst {
				b.tokens = r.burst
			}
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (r *udpRateLimiter) gc(now time.Time) {
	r.lastGC = now
	for k, b := range r.buckets {
		if now.Sub(b.last) > r.idle {
			delete(r.buckets, k)
		}
	}
}

type udpPacket struct {
	data []byte
	addr *net.UDPAddr
}

// UDPDropStats reports datagrams that were not processed.
type UDPDropStats struct {
	QueueFull   uint64
	RateLimited uint64
}

type BaseUDPService struct {
	name      string
	host      string
	port      int
	logger    *logger.EventLogger
	defense   *defense.DefenseSystem
	conn      *net.UDPConn
	wg        sync.WaitGroup
	ctx       context.Context
	cancel    context.CancelFunc
	isRunning bool
	mu        sync.RWMutex
	// lifecycleMu has the same role as on BaseTCPService: no Wait may race an
	// Add, and a restart cannot replace conn/ctx before old workers exit.
	lifecycleMu     sync.Mutex
	datagramHandler func(ctx context.Context, data []byte, srcAddr *net.UDPAddr) ([]byte, error)

	workers   int
	queueSize int
	queue     chan udpPacket
	limiter   *udpRateLimiter

	droppedQueueFull   atomic.Uint64
	droppedRateLimited atomic.Uint64
	reportMu           sync.Mutex
	lastReported       UDPDropStats
}

func NewBaseUDPService(
	name string,
	host string,
	port int,
	el *logger.EventLogger,
	ds *defense.DefenseSystem,
	handler func(ctx context.Context, data []byte, srcAddr *net.UDPAddr) ([]byte, error),
) *BaseUDPService {
	return &BaseUDPService{
		name:            name,
		host:            host,
		port:            port,
		logger:          el,
		defense:         ds,
		datagramHandler: handler,
		workers:         envInt("HONEYPOT_UDP_WORKERS", defaultUDPWorkers),
		queueSize:       envInt("HONEYPOT_UDP_QUEUE", defaultUDPQueue),
		limiter: newUDPRateLimiter(
			envInt("HONEYPOT_UDP_RATE_PER_SOURCE", defaultUDPRatePerSource),
			envInt("HONEYPOT_UDP_BURST_PER_SOURCE", defaultUDPBurstPerSource),
			udpMaxSources,
		),
	}
}

func (s *BaseUDPService) Name() string {
	return s.name
}

func (s *BaseUDPService) Port() int {
	return s.port
}

func (s *BaseUDPService) Proto() string {
	return "udp"
}

func (s *BaseUDPService) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.isRunning
}

// DropStats returns the number of datagrams dropped since Start.
func (s *BaseUDPService) DropStats() UDPDropStats {
	return UDPDropStats{
		QueueFull:   s.droppedQueueFull.Load(),
		RateLimited: s.droppedRateLimited.Load(),
	}
}

func (s *BaseUDPService) Start(ctx context.Context) error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.mu.Lock()
	if s.isRunning {
		s.mu.Unlock()
		return nil
	}

	addrStr := fmt.Sprintf("%s:%d", s.host, s.port)
	addr, err := net.ResolveUDPAddr("udp", addrStr)
	if err != nil {
		s.mu.Unlock()
		return err
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("failed to listen on UDP %s: %w", addrStr, err)
	}

	s.conn = conn
	s.isRunning = true
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.queue = make(chan udpPacket, s.queueSize)
	s.droppedQueueFull.Store(0)
	s.droppedRateLimited.Store(0)
	s.reportMu.Lock()
	s.lastReported = UDPDropStats{}
	s.reportMu.Unlock()
	s.mu.Unlock()

	s.LogEvent("service_started", map[string]interface{}{
		"summary": fmt.Sprintf("%s listening (UDP).", s.name),
	})

	var workersWG sync.WaitGroup
	for i := 0; i < s.workers; i++ {
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			s.worker()
		}()
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.readLoop()
		// readLoop is the only sender; closing lets workers drain and exit.
		close(s.queue)
		workersWG.Wait()
	}()

	s.wg.Add(1)
	go s.dropReporter()

	return nil
}

func (s *BaseUDPService) Stop() error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.mu.Lock()
	if !s.isRunning {
		s.mu.Unlock()
		return nil
	}
	s.isRunning = false
	s.cancel()
	s.conn.Close()
	s.mu.Unlock()

	s.wg.Wait()
	s.reportDrops()

	s.LogEvent("service_stopped", map[string]interface{}{
		"summary": fmt.Sprintf("%s stopped.", s.name),
	})

	return nil
}

func (s *BaseUDPService) readLoop() {
	buf := make([]byte, 4096)
	var backoff time.Duration
	for {
		n, srcAddr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Do not die silently on an unexpected read error: back off
			// and keep serving (IsRunning would otherwise lie).
			backoff = nextBackoff(backoff)
			log.Printf("[%s] ReadFromUDP error: %v; retrying in %v\n", s.name, err, backoff)
			t := time.NewTimer(backoff)
			select {
			case <-s.ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			continue
		}
		backoff = 0
		if srcAddr == nil {
			continue
		}

		if !s.limiter.allow(srcAddr.IP.String(), time.Now()) {
			s.droppedRateLimited.Add(1)
			continue
		}

		data := make([]byte, n)
		copy(data, buf[:n])

		select {
		case s.queue <- udpPacket{data: data, addr: srcAddr}:
		default:
			s.droppedQueueFull.Add(1)
		}
	}
}

func (s *BaseUDPService) worker() {
	for pkt := range s.queue {
		if s.ctx.Err() != nil {
			continue // drain without work during shutdown
		}
		s.safeHandle(pkt)
	}
}

func (s *BaseUDPService) safeHandle(pkt udpPacket) {
	defer func() {
		if r := recover(); r != nil {
			ip, port := "", 0
			if pkt.addr != nil {
				ip, port = pkt.addr.IP.String(), pkt.addr.Port
			}
			log.Printf("[%s] Panic recovered in datagram handler for %s:%d: %v\n%s", s.name, ip, port, r, debug.Stack())
			s.LogEvent("handler_panic", panicEventFields(r, ip, port))
		}
	}()
	s.handleDatagram(pkt.data, pkt.addr)
}

func (s *BaseUDPService) dropReporter() {
	defer s.wg.Done()
	t := time.NewTicker(udpDropReportInterval)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.reportDrops()
		}
	}
}

// reportDrops writes one summary event when datagrams were dropped since the
// previous report.
func (s *BaseUDPService) reportDrops() {
	s.reportMu.Lock()
	cur := s.DropStats()
	prev := s.lastReported
	if cur.QueueFull < prev.QueueFull || cur.RateLimited < prev.RateLimited {
		prev = UDPDropStats{} // counters were reset by a restart
	}
	dq, dr := cur.QueueFull-prev.QueueFull, cur.RateLimited-prev.RateLimited
	s.lastReported = cur
	s.reportMu.Unlock()
	if dq == 0 && dr == 0 {
		return
	}
	s.LogEvent("udp_datagrams_dropped", map[string]interface{}{
		"dropped_queue_full":   dq,
		"dropped_rate_limited": dr,
		"summary":              fmt.Sprintf("%s dropped %d datagrams (queue full) and %d (per-source rate limit).", s.name, dq, dr),
	})
}

func (s *BaseUDPService) handleDatagram(data []byte, srcAddr *net.UDPAddr) {
	peerIP := srcAddr.IP.String()

	// UDP sources are trivially spoofed, so UDP traffic is only filtered
	// against the blacklist and never counts towards an automated ban.
	if s.defense != nil && s.defense.IsBlacklisted(peerIP) {
		return
	}

	resp, err := s.datagramHandler(s.ctx, data, srcAddr)
	if err != nil {
		select {
		case <-s.ctx.Done():
			return
		default:
			s.LogEvent("connection_error", map[string]interface{}{
				"src_ip":   peerIP,
				"src_port": srcAddr.Port,
				"error":    err.Error(),
			})
		}
		return
	}

	if len(resp) > 0 {
		s.conn.WriteToUDP(resp, srcAddr)
	}
}

func (s *BaseUDPService) LogEvent(eventType string, fields map[string]interface{}) {
	payload := map[string]interface{}{
		"service":    s.name,
		"event_type": eventType,
	}
	for k, v := range fields {
		payload[k] = v
	}
	s.logger.Log(payload)
}
