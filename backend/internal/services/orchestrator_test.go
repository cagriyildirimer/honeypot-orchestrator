package services

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"honeypot-orchestrator/backend/internal/config"
	"honeypot-orchestrator/backend/internal/logger"
	"honeypot-orchestrator/backend/internal/system"
)

type memStore struct {
	mu      sync.Mutex
	data    map[string]string
	readErr error
	writes  map[string]int
}

func newMemStore() *memStore {
	return &memStore{data: map[string]string{}, writes: map[string]int{}}
}

func (m *memStore) GetSystemSetting(_ context.Context, key string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readErr != nil {
		return "", m.readErr
	}
	v, ok := m.data[key]
	if !ok {
		return "", pgx.ErrNoRows
	}
	return v, nil
}

func (m *memStore) SaveSystemSetting(_ context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[key] = value
	m.writes[key]++
	return nil
}

func (m *memStore) get(key string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.data[key]
}

type fakeService struct {
	name    string
	mu      sync.Mutex
	running bool
	ctx     context.Context
}

func (f *fakeService) Name() string         { return f.name }
func (f *fakeService) Port() int            { return 1 }
func (f *fakeService) Proto() string        { return "tcp" }
func (f *fakeService) PortNameHost() string { return "0.0.0.0" }
func (f *fakeService) Start(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running, f.ctx = true, ctx
	return nil
}
func (f *fakeService) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = false
	return nil
}
func (f *fakeService) IsRunning() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running
}

func newTestOrch(t *testing.T, store *memStore) (*Orchestrator, map[string]*fakeService) {
	t.Helper()
	svcs := map[string]*fakeService{}
	o := &Orchestrator{
		db:            store,
		config:        &config.AppConfig{Profile: "linux_server"},
		logger:        logger.NewDiscardLogger(),
		services:      map[string]HoneypotService{},
		overrides:     map[string]bool{},
		decoyNode:     true,
		startedAt:     time.Now(),
		activeProfile: "linux_server",
		applyNetwork:  func(string, []system.PortProto) {},
	}
	for _, n := range []string{"http_linux", "ssh_linux", "ftp_linux", "telnet_linux", "http_windows", "ssh_windows", "smb_windows", "rdp_windows"} {
		f := &fakeService{name: n}
		svcs[n] = f
		o.services[n] = f
	}
	return o, svcs
}

func TestStopDoesNotDeadlockWithSyncLoop(t *testing.T) {
	store := newMemStore()
	o, _ := newTestOrch(t, store)
	if err := o.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Hammer syncOnce concurrently so it is likely holding/awaiting o.mu.
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				o.syncOnce()
			}
		}
	}()
	done := make(chan struct{})
	go func() { o.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop deadlocked")
	}
	close(stop)
}

func TestServicesOutliveTheRequestContext(t *testing.T) {
	store := newMemStore()
	o, svcs := newTestOrch(t, store)
	if err := o.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer o.Stop()

	reqCtx, cancel := context.WithCancel(context.Background())
	if err := o.SetProfile(reqCtx, "windows_server"); err != nil {
		t.Fatal(err)
	}
	cancel() // the HTTP request finished

	f := svcs["smb_windows"]
	if !f.IsRunning() {
		t.Fatal("smb_windows should be running")
	}
	if f.ctx.Err() != nil {
		t.Fatal("service context was tied to the HTTP request")
	}
	if svcs["ssh_linux"].IsRunning() {
		t.Fatal("linux services should be stopped")
	}
}

func TestSyncDoesNotRevertRemoteProfileChange(t *testing.T) {
	store := newMemStore()
	o, svcs := newTestOrch(t, store)
	if err := o.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer o.Stop()

	// The web container (another process) switches the profile.
	remote := DBState{ActiveProfile: "windows_server", ServiceOverrides: map[string]bool{"rdp_windows": false}}
	b, _ := json.Marshal(remote)
	store.SaveSystemSetting(context.Background(), desiredStateKey, string(b))
	desiredWrites := store.writes[desiredStateKey]

	o.syncOnce()
	o.syncOnce()

	var got DBState
	_ = json.Unmarshal([]byte(store.get(desiredStateKey)), &got)
	if got.ActiveProfile != "windows_server" || got.ServiceOverrides["rdp_windows"] {
		t.Fatalf("desired state was overwritten: %+v", got)
	}
	if store.writes[desiredStateKey] != desiredWrites {
		t.Fatal("decoy node must not write the desired state")
	}
	if !svcs["smb_windows"].IsRunning() || svcs["rdp_windows"].IsRunning() {
		t.Fatal("remote state not applied")
	}
	var running []string
	_ = json.Unmarshal([]byte(store.get(runningStateKey)), &running)
	if len(running) == 0 {
		t.Fatal("running services not reported")
	}
	for _, r := range running {
		if r == "rdp_windows" {
			t.Fatal("rdp_windows reported running despite override")
		}
	}
}

func TestStartWithTransientDBErrorKeepsStoredProfile(t *testing.T) {
	store := newMemStore()
	b, _ := json.Marshal(DBState{ActiveProfile: "windows_server", ServiceOverrides: map[string]bool{}})
	store.data[desiredStateKey] = string(b)
	store.readErr = errors.New("connection refused")

	o, _ := newTestOrch(t, store)
	if err := o.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer o.Stop()
	if store.writes[desiredStateKey] != 0 {
		t.Fatal("a read error must not overwrite the stored profile")
	}

	// Once the DB is back, the stored profile wins.
	store.mu.Lock()
	store.readErr = nil
	store.mu.Unlock()
	o.syncOnce()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.activeProfile != "windows_server" {
		t.Fatalf("expected stored profile after recovery, got %s", o.activeProfile)
	}
}

func TestFirstStartSeedsConfigProfile(t *testing.T) {
	store := newMemStore()
	o, svcs := newTestOrch(t, store)
	if err := o.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer o.Stop()
	var got DBState
	_ = json.Unmarshal([]byte(store.get(desiredStateKey)), &got)
	if got.ActiveProfile != "linux_server" {
		t.Fatalf("expected config profile to be seeded, got %+v", got)
	}
	if !svcs["ssh_linux"].IsRunning() {
		t.Fatal("config profile services not started")
	}
}

func TestBaseTCPStopClosesActiveConnections(t *testing.T) {
	blocked := make(chan struct{})
	svc := NewBaseTCPService("test", "127.0.0.1", 0, logger.NewDiscardLogger(), nil,
		func(ctx context.Context, conn net.Conn) error {
			close(blocked)
			buf := make([]byte, 1)
			_, err := conn.Read(buf) // an attacker that never sends anything
			return err
		})
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", svc.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	<-blocked

	done := make(chan struct{})
	go func() { svc.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop waited for an idle client connection")
	}
}

func TestTarpitEndsOnStop(t *testing.T) {
	svc := NewBaseTCPService("test", "127.0.0.1", 0, logger.NewDiscardLogger(), nil, nil)
	svc.ctx, svc.cancel = context.WithCancel(context.Background())
	a, b := net.Pipe()
	defer b.Close()
	go func() { // attacker keeps sending so the tarpit enters its sleep
		for {
			if _, err := b.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	done := make(chan struct{})
	go func() { svc.tarpitConnection(a, "203.0.113.9", 1); close(done) }()
	time.Sleep(50 * time.Millisecond)
	svc.cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("tarpit ignored service shutdown")
	}
}
