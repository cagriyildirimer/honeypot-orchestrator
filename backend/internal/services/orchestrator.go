package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"honeypot-orchestrator/backend/internal/config"
	"honeypot-orchestrator/backend/internal/database"
	"honeypot-orchestrator/backend/internal/defense"
	"honeypot-orchestrator/backend/internal/logger"
	"honeypot-orchestrator/backend/internal/profiles"
	"honeypot-orchestrator/backend/internal/system"
)

// settingsStore is the part of the database the orchestrator needs.
type settingsStore interface {
	GetSystemSetting(ctx context.Context, key string) (string, error)
	SaveSystemSetting(ctx context.Context, key, value string) error
}

const (
	// desiredStateKey holds what the admin asked for (profile + overrides).
	// It is only written by SetProfile / ToggleService.
	desiredStateKey = "orchestrator_state"
	// runningStateKey holds what the decoy node actually runs. It is only
	// written by the decoy node. Keeping the two apart stops the decoy node
	// from overwriting a profile change made from the web container with a
	// stale copy (LAN mode runs them in different containers).
	runningStateKey = "orchestrator_running"

	syncInterval = 10 * time.Second
	dbTimeout    = 3 * time.Second
)

type Orchestrator struct {
	db            settingsStore
	config        *config.AppConfig
	logger        *logger.EventLogger
	defense       *defense.DefenseSystem
	services      map[string]HoneypotService
	activeProfile string
	overrides     map[string]bool
	lastReported  string
	decoyNode     bool
	mu            sync.Mutex
	ctx           context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	startedAt     time.Time

	// applyNetwork applies firewall / fingerprint settings; replaced in tests.
	applyNetwork func(profileName string, ports []system.PortProto)
}

type DBState struct {
	ActiveProfile    string          `json:"active_profile"`
	ServiceOverrides map[string]bool `json:"service_overrides"`
	// RunningServices is only read for backwards compatibility with state
	// written by older versions; see runningStateKey.
	RunningServices []string `json:"running_services,omitempty"`
}

func NewOrchestrator(
	db *database.DB,
	cfg *config.AppConfig,
	el *logger.EventLogger,
	ds *defense.DefenseSystem,
) *Orchestrator {
	o := &Orchestrator{
		db:            db,
		config:        cfg,
		logger:        el,
		defense:       ds,
		services:      make(map[string]HoneypotService),
		activeProfile: cfg.Profile,
		overrides:     make(map[string]bool),
		startedAt:     time.Now(),
		decoyNode:     os.Getenv("HONEYPOT_DECOYS_ENABLED") != "false",
	}
	o.applyNetwork = func(profileName string, ports []system.PortProto) {
		system.ApplyProfileNetworkSettings(profileName, o.logger, ports, o.config.Web.Port, o.config.Web.Enabled)
	}
	if externalFirewall() {
		// The pod's firewall guard follows orchestrator_running itself.
		o.applyNetwork = func(string, []system.PortProto) {}
	}

	// Initialize all possible services (in stopped state)
	prof := profiles.GetProfile(o.activeProfile)

	for name, c := range cfg.Services {
		tmpl := serviceTemplate(name)
		if factory, ok := Registry[tmpl]; ok {
			o.services[name] = factory(name, c.Host, c.Port, el, ds, prof)
		} else {
			log.Printf("Unknown service template type for service: %s", name)
		}
	}

	return o
}

var servicePrefixes = []string{"http_", "telnet_", "ssh_", "ftp_", "rdp_", "dns_", "ldaps_", "llmnr_", "nbtnns_", "netbios_", "rpc_", "ldap_", "mssql_", "smb_", "winrm_"}

func serviceTemplate(name string) string {
	for _, prefix := range servicePrefixes {
		if strings.HasPrefix(name, prefix) {
			return prefix[:len(prefix)-1]
		}
	}
	return name
}

func (o *Orchestrator) Start(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.ctx, o.cancel = context.WithCancel(ctx)

	if !o.decoyNode {
		log.Println("[ORCHESTRATOR] Running in Web-only mode. Decoy services disabled.")
		return nil
	}

	dbCtx, cancel := context.WithTimeout(o.ctx, dbTimeout)
	state, err := o.getDBState(dbCtx)
	cancel()
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// First start: seed the desired state from config (HONEYPOT_PROFILE).
		name := o.config.Profile
		if profiles.GetProfile(name) == nil {
			name = "empty"
		}
		state = DBState{ActiveProfile: name, ServiceOverrides: map[string]bool{}}
		if err := o.saveDesiredState(o.ctx, state); err != nil {
			log.Printf("[ORCHESTRATOR] Failed to seed orchestrator state: %v\n", err)
		}
	case err != nil:
		// A transient DB error must not wipe the admin's chosen profile:
		// run the config profile now and let syncLoop pick up the real state.
		log.Printf("[ORCHESTRATOR] Could not read orchestrator state (%v); starting with config profile %q.\n", err, o.config.Profile)
		state = DBState{ActiveProfile: o.config.Profile, ServiceOverrides: map[string]bool{}}
	}

	o.activeProfile = state.ActiveProfile
	o.overrides = state.ServiceOverrides
	o.applyState(state.ActiveProfile, state.ServiceOverrides)

	o.wg.Add(1)
	go o.syncLoop()

	return nil
}

// Stop cancels the sync loop and stops every service. The loop is waited for
// without holding o.mu: it takes o.mu itself, and waiting for it while
// holding the lock used to deadlock shutdown.
func (o *Orchestrator) Stop() error {
	o.mu.Lock()
	cancel := o.cancel
	o.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	o.wg.Wait()

	if !o.decoyNode {
		return nil
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	var wg sync.WaitGroup
	for _, svc := range o.services {
		if svc.IsRunning() {
			wg.Add(1)
			go func(svc HoneypotService) {
				defer wg.Done()
				svc.Stop()
			}(svc)
		}
	}
	wg.Wait()

	if !externalFirewall() {
		system.CleanupFirewall()
	}
	return nil
}

func (o *Orchestrator) Uptime() time.Duration {
	return time.Since(o.startedAt)
}

// SetProfile records a new desired profile (clearing overrides) and, on the
// decoy node, applies it right away. ctx only bounds the database calls; the
// services themselves live as long as the orchestrator, not the request.
func (o *Orchestrator) SetProfile(ctx context.Context, name string) error {
	if profiles.GetProfile(name) == nil {
		return fmt.Errorf("unknown profile: %s", name)
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	state := DBState{ActiveProfile: name, ServiceOverrides: map[string]bool{}}
	if err := o.saveDesiredState(ctx, state); err != nil {
		return err
	}

	o.activeProfile = name
	o.overrides = state.ServiceOverrides
	if o.decoyNode {
		o.applyState(name, state.ServiceOverrides)
	}
	return nil
}

func (o *Orchestrator) ToggleService(ctx context.Context, name string, enabled bool) bool {
	o.mu.Lock()
	defer o.mu.Unlock()

	if _, ok := o.services[name]; !ok {
		return false
	}

	// Read-modify-write against the DB so a toggle made on another node
	// (LAN mode: web vs decoys) is not lost.
	state, err := o.getDBState(ctx)
	if err != nil {
		state = DBState{ActiveProfile: o.activeProfile, ServiceOverrides: copyOverrides(o.overrides)}
	}
	state.ServiceOverrides[name] = enabled
	state.RunningServices = nil

	if err := o.saveDesiredState(ctx, state); err != nil {
		return false
	}

	o.activeProfile = state.ActiveProfile
	o.overrides = state.ServiceOverrides
	if o.decoyNode {
		o.applyState(state.ActiveProfile, state.ServiceOverrides)
	}
	return true
}

func copyOverrides(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (o *Orchestrator) getDBState(ctx context.Context) (DBState, error) {
	val, err := o.db.GetSystemSetting(ctx, desiredStateKey)
	if err != nil {
		return DBState{}, err
	}

	var state DBState
	if err := json.Unmarshal([]byte(val), &state); err != nil {
		return DBState{}, err
	}

	if state.ServiceOverrides == nil {
		state.ServiceOverrides = make(map[string]bool)
	}
	return state, nil
}

func (o *Orchestrator) saveDesiredState(ctx context.Context, state DBState) error {
	state.RunningServices = nil
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return o.db.SaveSystemSetting(ctx, desiredStateKey, string(b))
}

// readRunningServices returns the services the decoy node reported as
// running, falling back to the legacy field inside the desired state.
func (o *Orchestrator) readRunningServices(ctx context.Context) ([]string, bool) {
	if val, err := o.db.GetSystemSetting(ctx, runningStateKey); err == nil {
		var list []string
		if json.Unmarshal([]byte(val), &list) == nil {
			return list, true
		}
	}
	if state, err := o.getDBState(ctx); err == nil && state.RunningServices != nil {
		return state.RunningServices, true
	}
	return nil, false
}

// reportRunning writes the running list if it changed. Caller holds o.mu.
func (o *Orchestrator) reportRunning(running []string) {
	sort.Strings(running)
	if running == nil {
		running = []string{}
	}
	b, _ := json.Marshal(running)
	if string(b) == o.lastReported {
		return
	}
	ctx, cancel := context.WithTimeout(o.ctx, dbTimeout)
	defer cancel()
	if err := o.db.SaveSystemSetting(ctx, runningStateKey, string(b)); err != nil {
		log.Printf("[ORCHESTRATOR] Failed to report running services: %v\n", err)
		return
	}
	o.lastReported = string(b)
}

// applyState converges the running services onto the given profile and
// overrides. Caller holds o.mu. Services are always started with the
// orchestrator's own context so they are not tied to an HTTP request.
func (o *Orchestrator) applyState(profileName string, overrides map[string]bool) {
	prof := profiles.GetProfile(profileName)
	if prof == nil {
		prof = profiles.GetProfile("empty")
	}

	// Determine targeted services
	targetServices := make(map[string]bool)
	for _, name := range prof.Services {
		targetServices[name] = true
	}

	// Apply overrides
	for name, enabled := range overrides {
		if enabled {
			targetServices[name] = true
		} else {
			delete(targetServices, name)
		}
	}

	// Sync profiles for profile-aware services
	for _, svc := range o.services {
		if pAware, ok := svc.(interface {
			SetProfile(*profiles.HoneypotProfile)
		}); ok {
			pAware.SetProfile(prof)
		}
	}

	// Stop services that shouldn't be running
	for name, svc := range o.services {
		if svc.IsRunning() && !targetServices[name] {
			log.Printf("[ORCHESTRATOR] Stopping service %s...\n", name)
			svc.Stop()
		}
	}

	// Start services that should be running
	var runningList []string
	for name := range targetServices {
		if svc, ok := o.services[name]; ok {
			if !svc.IsRunning() {
				log.Printf("[ORCHESTRATOR] Starting service %s on port %d...\n", name, svc.Port())
				if err := svc.Start(o.ctx); err != nil {
					log.Printf("[ORCHESTRATOR] Error starting service %s: %v\n", name, err)
				}
			}
			if svc.IsRunning() {
				runningList = append(runningList, name)
			}
		}
	}
	sort.Strings(runningList)
	o.reportRunning(append([]string(nil), runningList...))

	// Update network parameters & firewall based on running ports
	var activePorts []system.PortProto
	for _, name := range runningList {
		if svc, ok := o.services[name]; ok {
			activePorts = append(activePorts, system.PortProto{
				Port:  svc.Port(),
				Proto: svc.Proto(),
			})
		}
	}
	o.applyNetwork(profileName, activePorts)

	// Log orchestrator profile change
	o.logger.Log(map[string]interface{}{
		"service":          "orchestrator",
		"event_type":       "profile_changed",
		"summary":          fmt.Sprintf("Active profile switched to %s.", prof.DisplayName),
		"profile":          profileName,
		"running_services": runningList,
	})
}

func (o *Orchestrator) syncLoop() {
	defer o.wg.Done()

	ticker := time.NewTicker(syncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-o.ctx.Done():
			return
		case <-ticker.C:
			o.syncOnce()
		}
	}
}

// syncOnce picks up desired-state changes made by another node and reports
// the running services. Reading and applying happen under o.mu, so a state
// read here can never be older than one applied by SetProfile/ToggleService.
func (o *Orchestrator) syncOnce() {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ORCHESTRATOR] Panic recovered in syncLoop: %v\n", r)
		}
	}()

	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ctx.Err() != nil {
		return
	}

	dbCtx, cancel := context.WithTimeout(o.ctx, dbTimeout)
	state, err := o.getDBState(dbCtx)
	cancel()
	if err == nil && (state.ActiveProfile != o.activeProfile || !sameOverrides(state.ServiceOverrides, o.overrides)) {
		log.Printf("[ORCHESTRATOR] Desired state changed in DB (profile %s, overrides %v)\n", state.ActiveProfile, state.ServiceOverrides)
		o.activeProfile = state.ActiveProfile
		o.overrides = state.ServiceOverrides
		o.applyState(state.ActiveProfile, state.ServiceOverrides)
		return
	}

	var running []string
	for name, svc := range o.services {
		if svc.IsRunning() {
			running = append(running, name)
		}
	}
	o.reportRunning(running)
}

func sameOverrides(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

// ServiceStatus matches the frontend API structure requirements
type WebServiceStatus struct {
	Name        string `json:"name"`
	Host        string `json:"host"`
	DisplayHost string `json:"display_host"`
	Template    string `json:"template"`
	Port        int    `json:"port"`
	Running     bool   `json:"running"`
	Enabled     bool   `json:"enabled"`
}

func (o *Orchestrator) GetServicesStatus(displayHost string) []WebServiceStatus {
	// Read state from database to get latest active profile and overrides
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	state, err := o.getDBState(ctx)
	var activeProfile string
	var overrides map[string]bool
	runningMap := make(map[string]bool)
	reported, haveReport := o.readRunningServices(ctx)

	if err == nil {
		activeProfile = state.ActiveProfile
		overrides = state.ServiceOverrides
		for _, s := range reported {
			runningMap[s] = true
		}
	} else {
		o.mu.Lock()
		activeProfile = o.activeProfile
		overrides = o.overrides
		o.mu.Unlock()
	}

	o.mu.Lock()
	if activeProfile == "" {
		activeProfile = o.activeProfile
	}
	if overrides == nil {
		overrides = o.overrides
	}

	isDecoyNode := o.decoyNode

	// Always sync live running status from registered services if decoys are locally running
	if isDecoyNode {
		for name, svc := range o.services {
			if svc.IsRunning() {
				runningMap[name] = true
			} else {
				runningMap[name] = false
			}
		}
	} else {
		// If running in Web-only API mode (macvlan/multi-container LAN), and DB had no runningServices list yet,
		// default target services of the active profile to running
		if !haveReport {
			prof := profiles.GetProfile(activeProfile)
			if prof != nil {
				for _, s := range prof.Services {
					runningMap[s] = true
				}
			}
		}
	}
	o.mu.Unlock()

	// Apply explicit overrides
	for name, enabled := range overrides {
		if !enabled {
			runningMap[name] = false
		} else {
			if isDecoyNode {
				if svc, ok := o.services[name]; ok {
					runningMap[name] = svc.IsRunning()
				} else {
					runningMap[name] = true
				}
			} else {
				runningMap[name] = true
			}
		}
	}

	// Override displayHost if HONEYPOT_LAN_IP is set
	targetDisplayHost := displayHost
	if lanIP := os.Getenv("HONEYPOT_LAN_IP"); lanIP != "" {
		targetDisplayHost = lanIP
	}

	prof := profiles.GetProfile(activeProfile)
	visible := make(map[string]bool)
	if prof != nil {
		for _, s := range prof.Services {
			visible[s] = true
		}
	}
	for name, enabled := range overrides {
		if enabled {
			visible[name] = true
		}
	}

	var list []WebServiceStatus
	o.mu.Lock()
	defer o.mu.Unlock()

	for name, svc := range o.services {
		if !visible[name] {
			continue
		}

		tmpl := serviceTemplate(name)

		enabled := false
		if cfg, ok := o.config.Services[name]; ok {
			enabled = cfg.Enabled
		}

		list = append(list, WebServiceStatus{
			Name:        name,
			Host:        svc.PortNameHost(),
			DisplayHost: targetDisplayHost,
			Template:    tmpl,
			Port:        svc.Port(),
			Running:     runningMap[name],
			Enabled:     enabled,
		})
	}

	sort.Slice(list, func(i, j int) bool {
		return list[i].Name < list[j].Name
	})
	return list
}

// Fallback host method implementation in HoneypotService
func (b *BaseTCPService) PortNameHost() string {
	return b.host
}

func (b *BaseUDPService) PortNameHost() string {
	return b.host
}

// externalFirewall: iptables are managed by the decoy pod's firewall guard
// (HONEYPOT_FIREWALL=external), not by this process.
func externalFirewall() bool { return os.Getenv("HONEYPOT_FIREWALL") == "external" }
