package firewall

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"honeypot-orchestrator/backend/internal/config"
	"honeypot-orchestrator/backend/internal/database"
	"honeypot-orchestrator/backend/internal/defense"
	"honeypot-orchestrator/backend/internal/logger"
	"honeypot-orchestrator/backend/internal/system"
)

// ReadyFile is written once the egress filter is in place; the compose
// healthcheck waits for it before the decoys start (fail closed).
const ReadyFile = "/tmp/firewall-ready"

// Config of the guard.
type Config struct {
	Allow     []hostPort
	FetchRate string // "" = no outbound HTTP(S)
}

// ConfigFromEnv reads HONEYPOT_EGRESS_ALLOW and HONEYPOT_EGRESS_FETCH_RATE.
func ConfigFromEnv() (Config, error) {
	allow, err := ParseAllowList(os.Getenv("HONEYPOT_EGRESS_ALLOW"))
	if err != nil {
		return Config{}, err
	}
	c := Config{Allow: allow, FetchRate: os.Getenv("HONEYPOT_EGRESS_FETCH_RATE")}
	if c.FetchRate == "" {
		c.FetchRate = "20/minute"
	}
	if strings.EqualFold(os.Getenv("HONEYPOT_PAYLOAD_FETCH"), "false") || c.FetchRate == "off" {
		c.FetchRate = ""
	}
	return c, nil
}

type runner func(bin string, args ...string) error

func execRun(bin string, args ...string) error {
	out, err := exec.Command(bin, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", bin, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// installChain replaces the rules of chain without a window in which
// nothing is filtered: the new rules go into a fresh chain that is hooked
// in before the old one is removed, then renamed.
func installChain(run runner, bin, hook, chain string, rules [][]string) error {
	tmp := chain + "_N"
	_ = run(bin, "-D", hook, "-j", tmp)
	_ = run(bin, "-F", tmp)
	_ = run(bin, "-X", tmp)
	if err := run(bin, "-N", tmp); err != nil {
		return err
	}
	for _, r := range rules {
		rr := append([]string(nil), r...)
		rr[1] = tmp
		if err := run(bin, rr...); err != nil {
			return err
		}
	}
	if err := run(bin, "-I", hook, "1", "-j", tmp); err != nil {
		return err
	}
	for run(bin, "-D", hook, "-j", chain) == nil {
	}
	_ = run(bin, "-F", chain)
	_ = run(bin, "-X", chain)
	return run(bin, "-E", tmp, chain)
}

// ensureRejectChain creates a chain that rejects everything it receives.
// An existing chain is left alone (never flushed): no gap, and its counter
// keeps counting.
func ensureRejectChain(run runner, bin, chain string) error {
	_ = run(bin, "-N", chain)
	if run(bin, "-C", chain, "-j", "REJECT") == nil {
		return nil
	}
	return run(bin, "-A", chain, "-j", "REJECT")
}

// hasGlobalIPv6 reports whether the namespace has a non-link-local IPv6
// address (then an IPv6 filter is mandatory).
func hasGlobalIPv6() bool {
	f, err := os.Open("/proc/net/if_inet6")
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || fields[5] == "lo" || strings.HasPrefix(fields[0], "fe80") {
			continue
		}
		return true
	}
	return false
}

// Guard keeps the rules of the decoy pod in place.
type Guard struct {
	cfg    Config
	app    *config.AppConfig
	db     *database.DB
	events *logger.EventLogger
	run    runner
	lookup func(string) ([]net.IP, error)

	allowKey   string
	inputKey   string
	lastDenied map[string]uint64
}

func NewGuard(cfg Config, app *config.AppConfig, db *database.DB, events *logger.EventLogger) *Guard {
	return &Guard{cfg: cfg, app: app, db: db, events: events, run: execRun, lookup: net.LookupIP, lastDenied: map[string]uint64{}}
}

// applyEgress (re)installs the egress filter when the resolved allowlist
// changed. The first call must succeed.
func (g *Guard) applyEgress(ctx context.Context) error {
	entries := append([]hostPort(nil), g.cfg.Allow...)
	entries = append(entries, g.siemTargets(ctx)...)
	allow, missing := resolve(entries, g.lookup)
	keys := make([]string, 0, len(allow))
	for _, a := range allow {
		keys = append(keys, a.key())
	}
	key := strings.Join(keys, ",") + "|" + g.cfg.FetchRate
	if key == g.allowKey {
		return nil
	}
	for _, bin := range []string{"iptables"} {
		for _, c := range []string{denyLANChain, denyOtherChain} {
			if err := ensureRejectChain(g.run, bin, c); err != nil {
				return err
			}
		}
	}
	if err := installChain(g.run, "iptables", "OUTPUT", egressChain, EgressRules(egressChain, allow, g.cfg.FetchRate)); err != nil {
		return err
	}
	if err := ensureRejectChain(g.run, "ip6tables", denyOtherChain); err == nil {
		if err := installChain(g.run, "ip6tables", "OUTPUT", egressChain, EgressRulesV6(egressChain)); err != nil && hasGlobalIPv6() {
			return fmt.Errorf("IPv6 egress filter: %w", err)
		}
	} else if hasGlobalIPv6() {
		return fmt.Errorf("IPv6 is configured but ip6tables does not work: %w", err)
	}
	g.allowKey = key
	desc := make([]string, 0, len(allow))
	for _, a := range allow {
		desc = append(desc, fmt.Sprintf("%s(%s) %s/%d", a.Host, a.IP, a.Proto, a.Port))
	}
	fetch := "off"
	if g.cfg.FetchRate != "" {
		fetch = "HTTP(S) to public addresses, " + g.cfg.FetchRate
	}
	log.Printf("[FIREWALL] egress filter applied: allow %s; fetch %s\n", strings.Join(desc, ", "), fetch)
	if len(missing) > 0 {
		log.Printf("[FIREWALL] not resolvable yet (retrying): %s\n", strings.Join(missing, ", "))
		g.allowKey = "" // try again on the next refresh
	}
	return nil
}

// siemTargets adds the configured SIEM destinations: the forwarder runs in
// the decoy process.
func (g *Guard) siemTargets(ctx context.Context) []hostPort {
	if g.db == nil {
		return nil
	}
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	val, err := g.db.GetSystemSetting(qctx, "siem_config")
	if err != nil || val == "" {
		return nil
	}
	return parseSIEMTargets(val)
}

type siemTarget struct {
	Enabled  bool   `json:"enabled"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

func parseSIEMTargets(val string) []hostPort {
	var list []siemTarget
	if json.Unmarshal([]byte(val), &list) != nil {
		var wrapped struct {
			Configs []siemTarget `json:"configs"`
		}
		if json.Unmarshal([]byte(val), &wrapped) != nil {
			return nil
		}
		list = wrapped.Configs
	}
	var out []hostPort
	for _, t := range list {
		if !t.Enabled || t.Host == "" {
			continue
		}
		host := t.Host
		for _, p := range []string{"https://", "http://"} {
			host = strings.TrimPrefix(host, p)
		}
		if i := strings.IndexAny(host, "/:"); i >= 0 {
			host = host[:i]
		}
		port := t.Port
		proto := "tcp"
		switch strings.ToLower(t.Protocol) {
		case "udp":
			proto = "udp"
		case "http":
			if port == 0 {
				port = 80
			}
		}
		if port <= 0 || port > 65535 || host == "" {
			continue
		}
		out = append(out, hostPort{Host: host, Port: port, Proto: proto})
	}
	return out
}

var udpPrefixes = []string{"dns_", "llmnr_", "nbtnns_"}

// inputPorts maps running decoy services to the ports they listen on.
func inputPorts(app *config.AppConfig, running []string) []system.PortProto {
	var out []system.PortProto
	for _, name := range running {
		sc, ok := app.Services[name]
		if !ok || sc.Port <= 0 {
			continue
		}
		proto := "tcp"
		for _, p := range udpPrefixes {
			if strings.HasPrefix(name, p) {
				proto = "udp"
			}
		}
		out = append(out, system.PortProto{Port: sc.Port, Proto: proto})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

// syncInput follows the profile and the services the decoys report.
func (g *Guard) syncInput(ctx context.Context) {
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	profile := g.app.Profile
	if val, err := g.db.GetSystemSetting(qctx, "orchestrator_state"); err == nil {
		var st struct {
			ActiveProfile string `json:"active_profile"`
		}
		if json.Unmarshal([]byte(val), &st) == nil && st.ActiveProfile != "" {
			profile = st.ActiveProfile
		}
	}
	val, err := g.db.GetSystemSetting(qctx, "orchestrator_running")
	if err != nil {
		return // decoys not up yet: inbound stays as Docker set it
	}
	var running []string
	if json.Unmarshal([]byte(val), &running) != nil {
		return
	}
	ports := inputPorts(g.app, running)
	b, _ := json.Marshal(ports)
	key := profile + string(b)
	if key == g.inputKey {
		return
	}
	g.inputKey = key
	system.ApplyProfileNetworkSettings(profile, g.events, ports, 0, false)
	log.Printf("[FIREWALL] inbound allowlist: profile %s, %d ports\n", profile, len(ports))
}

// readCounter returns the packet count of the first rule of a chain.
func readCounter(bin, chain string) (uint64, error) {
	out, err := exec.Command(bin, "-L", chain, "-v", "-x", "-n").Output()
	if err != nil {
		return 0, err
	}
	lines := strings.Split(string(out), "\n")
	if len(lines) < 3 {
		return 0, errors.New("no rule")
	}
	f := strings.Fields(lines[2])
	if len(f) == 0 {
		return 0, errors.New("no counter")
	}
	return strconv.ParseUint(f[0], 10, 64)
}

// reportDenied logs refused connection attempts: a decoy reaching for the
// LAN or an arbitrary port is the clearest sign that it was taken over.
func (g *Guard) reportDenied() {
	for _, c := range []struct{ bin, chain, kind string }{
		{"iptables", denyLANChain, "lan"},
		{"iptables", denyOtherChain, "internet"},
		{"ip6tables", denyOtherChain, "ipv6"},
	} {
		n, err := readCounter(c.bin, c.chain)
		if err != nil {
			continue
		}
		key := c.bin + c.chain
		prev, seen := g.lastDenied[key]
		g.lastDenied[key] = n
		if !seen || n <= prev {
			continue
		}
		delta := n - prev
		log.Printf("[FIREWALL] blocked %d outbound packets (%s)\n", delta, c.kind)
		g.events.Log(map[string]interface{}{
			"service":    "firewall",
			"event_type": "egress_blocked",
			"src_ip":     "N/A",
			"target":     c.kind,
			"packets":    delta,
			"summary":    fmt.Sprintf("Decoy pod tried %d outbound packets to forbidden %s destinations (blocked)", delta, c.kind),
		})
	}
}

// Run applies the filter, signals readiness, then keeps everything in sync.
func (g *Guard) Run(ctx context.Context, ds *defense.DefenseSystem) error {
	_ = os.Remove(ReadyFile)
	if err := g.applyEgress(ctx); err != nil {
		return fmt.Errorf("egress filter: %w", err)
	}
	if err := os.WriteFile(ReadyFile, []byte(time.Now().UTC().Format(time.RFC3339)), 0644); err != nil {
		return err
	}
	g.reportDenied() // baseline counters
	g.events.Log(map[string]interface{}{
		"service": "firewall", "event_type": "firewall_ready", "src_ip": "N/A",
		"summary": "Decoy egress filter, inbound allowlist and blacklist are active.",
	})
	ds.StartSync(ctx, system.SyncBlacklistFirewall)
	g.syncInput(ctx)

	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		n++
		g.syncInput(ctx)
		if n%3 == 0 {
			if err := g.applyEgress(ctx); err != nil {
				log.Printf("[FIREWALL] egress refresh failed (previous rules stay): %v\n", err)
			}
		}
		if n%6 == 0 {
			g.reportDenied()
		}
	}
}
