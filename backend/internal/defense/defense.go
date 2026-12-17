package defense

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot-orchestrator/backend/internal/database"
)

// AutoBanConfig controls the optional automated ban. Automated bans are off
// unless an admin enables them: a honeypot exists to observe attackers, and
// blocking them early throws away exactly the data we want.
type AutoBanConfig struct {
	// Threshold is the number of suspicious events (see suspiciousEventTypes)
	// from one source inside Window that triggers a ban.
	Threshold int
	Window    time.Duration
	// TTL is how long an automated ban lasts. Manual bans never expire.
	TTL time.Duration
}

func DefaultAutoBanConfig() AutoBanConfig {
	return AutoBanConfig{Threshold: 30, Window: 10 * time.Minute, TTL: 24 * time.Hour}
}

// AutoBanConfigFromEnv reads HONEYPOT_AUTOBAN_THRESHOLD, HONEYPOT_AUTOBAN_WINDOW
// and HONEYPOT_AUTOBAN_TTL (Go durations such as "10m", "24h").
func AutoBanConfigFromEnv() AutoBanConfig {
	cfg := DefaultAutoBanConfig()
	if v, err := strconv.Atoi(os.Getenv("HONEYPOT_AUTOBAN_THRESHOLD")); err == nil && v > 0 {
		cfg.Threshold = v
	}
	if v, err := time.ParseDuration(os.Getenv("HONEYPOT_AUTOBAN_WINDOW")); err == nil && v > 0 {
		cfg.Window = v
	}
	if v, err := time.ParseDuration(os.Getenv("HONEYPOT_AUTOBAN_TTL")); err == nil && v > 0 {
		cfg.TTL = v
	}
	return cfg
}

// suspiciousEventTypes are the events that count towards an automated ban:
// credential guessing and protocol abuse. Plain connections and scans do not
// count (an nmap sweep must not get the scanner banned), UDP never counts
// (source addresses are trivially spoofed), and post-login activity does not
// count either, because that is the most valuable thing a honeypot records.
var suspiciousEventTypes = map[string]bool{
	"login_attempt":      true, // SSH, Telnet, FTP, SMB, MSSQL, LDAP
	"credential_attempt": true, // HTTP login forms / basic auth
	"ftp_bounce_attempt": true,
}

func IsSuspiciousEventType(eventType string) bool {
	return suspiciousEventTypes[eventType]
}

// syncInterval is how often every node reloads the blacklist from the
// database. In LAN mode bans are added by the web container but enforced by
// the decoy container, so the database is the only shared source of truth.
const syncInterval = 15 * time.Second

// FirewallSyncer receives the full set of active ban targets after every sync.
type FirewallSyncer func(targets []string)

type DefenseSystem struct {
	db  *database.DB
	cfg AutoBanConfig

	mu          sync.RWMutex
	blocked     map[string]time.Time // target -> expiry (zero = permanent)
	blockedNets []netip.Prefix
	whitelist   map[string]struct{}
	autoEnabled bool
	hits        map[string][]time.Time

	// banFn persists an automated ban; replaced in tests.
	banFn   func(ip string, expires time.Time)
	syncNow chan struct{}

	// readOnlyPurge: this node may not delete from the blacklist (decoy
	// role); expired bans are ignored locally and purged by the panel node.
	readOnlyPurge bool
}

// SetPurgeExpired controls whether this node deletes expired bans. Decoy
// nodes run with an insert-only role and leave the purge to the panel.
func (ds *DefenseSystem) SetPurgeExpired(on bool) { ds.readOnlyPurge = !on }

func NewDefenseSystem(db *database.DB) *DefenseSystem {
	ds := &DefenseSystem{
		db:        db,
		cfg:       AutoBanConfigFromEnv(),
		blocked:   make(map[string]time.Time),
		whitelist: make(map[string]struct{}),
		hits:      make(map[string][]time.Time),
		syncNow:   make(chan struct{}, 1),
	}
	ds.banFn = ds.persistAutoBan
	return ds
}

// ErrInvalidTarget is returned for list entries that are not an IP, a CIDR
// or a MAC address.
var ErrInvalidTarget = errors.New("target must be an IP address, CIDR range or MAC address")

// NormalizeTarget validates a black/whitelist entry and returns its canonical
// form (IPv4-mapped IPv6 unwrapped, CIDR masked, MAC lower-cased).
func NormalizeTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if addr, err := netip.ParseAddr(raw); err == nil {
		if addr.Zone() != "" {
			return "", ErrInvalidTarget
		}
		return addr.Unmap().String(), nil
	}
	if p, err := netip.ParsePrefix(raw); err == nil {
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked().String(), nil
	}
	if mac, err := net.ParseMAC(raw); err == nil && len(mac) == 6 {
		return mac.String(), nil
	}
	return "", ErrInvalidTarget
}

func normalizePeer(ip string) string {
	if addr, err := netip.ParseAddr(ip); err == nil {
		return addr.Unmap().String()
	}
	return ip
}

// IsBlacklisted reports whether a peer IP is banned. It reads the in-memory
// copy maintained by the sync loop, so it costs no database round trip per
// connection.
func (ds *DefenseSystem) IsBlacklisted(ip string) bool {
	ip = normalizePeer(ip)
	now := time.Now()
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	if exp, ok := ds.blocked[ip]; ok && (exp.IsZero() || exp.After(now)) {
		return true
	}
	if len(ds.blockedNets) > 0 {
		if addr, err := netip.ParseAddr(ip); err == nil {
			for _, p := range ds.blockedNets {
				if p.Contains(addr) {
					return true
				}
			}
		}
	}
	return false
}

// StartSync loads the lists immediately and then keeps them in sync with the
// database. fw (may be nil) is called with the active targets on every pass;
// only nodes that host decoys should pass one, because that is the network
// namespace that has to drop the traffic.
func (ds *DefenseSystem) StartSync(ctx context.Context, fw FirewallSyncer) {
	ds.syncOnce(ctx, fw)
	go func() {
		ticker := time.NewTicker(syncInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			case <-ds.syncNow:
			}
			ds.syncOnce(ctx, fw)
			ds.pruneHits(time.Now())
		}
	}()
}

func (ds *DefenseSystem) requestSync() {
	select {
	case ds.syncNow <- struct{}{}:
	default:
	}
}

func (ds *DefenseSystem) syncOnce(parent context.Context, fw FirewallSyncer) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()

	if !ds.readOnlyPurge {
		if _, err := ds.db.Pool.Exec(ctx, "DELETE FROM blacklist WHERE expires_at IS NOT NULL AND expires_at <= NOW()"); err != nil {
			log.Printf("[DEFENSE] Failed to purge expired bans: %v\n", err)
		}
	}

	blocked := make(map[string]time.Time)
	rows, err := ds.db.Pool.Query(ctx, "SELECT ip, expires_at FROM blacklist")
	if err != nil {
		log.Printf("[DEFENSE] Blacklist sync failed, keeping previous state: %v\n", err)
		return
	}
	for rows.Next() {
		var ip string
		var exp *time.Time
		if err := rows.Scan(&ip, &exp); err != nil {
			continue
		}
		var e time.Time
		if exp != nil {
			if !exp.After(time.Now()) {
				continue // expired; the panel node purges it
			}
			e = *exp
		}
		blocked[ip] = e
	}
	rows.Close()
	if rows.Err() != nil {
		log.Printf("[DEFENSE] Blacklist sync failed, keeping previous state: %v\n", rows.Err())
		return
	}

	whitelist := make(map[string]struct{})
	if wrows, err := ds.db.Pool.Query(ctx, "SELECT ip FROM whitelist"); err == nil {
		for wrows.Next() {
			var ip string
			if wrows.Scan(&ip) == nil {
				whitelist[ip] = struct{}{}
			}
		}
		wrows.Close()
	}

	auto := ds.IsAutoBlacklistEnabled(ctx)

	ds.mu.Lock()
	ds.setBlockedLocked(blocked)
	ds.whitelist = whitelist
	ds.autoEnabled = auto
	ds.mu.Unlock()

	if fw != nil {
		fw(ds.activeTargets())
	}
}

func (ds *DefenseSystem) setBlockedLocked(blocked map[string]time.Time) {
	ds.blocked = blocked
	ds.blockedNets = ds.blockedNets[:0]
	for t := range blocked {
		if p, err := netip.ParsePrefix(t); err == nil {
			ds.blockedNets = append(ds.blockedNets, p)
		}
	}
}

func (ds *DefenseSystem) activeTargets() []string {
	now := time.Now()
	ds.mu.RLock()
	out := make([]string, 0, len(ds.blocked))
	for t, exp := range ds.blocked {
		if exp.IsZero() || exp.After(now) {
			out = append(out, t)
		}
	}
	ds.mu.RUnlock()
	sort.Strings(out)
	return out
}

func (ds *DefenseSystem) IsWhitelisted(ctx context.Context, ip string) (bool, error) {
	var exists bool
	query := "SELECT EXISTS(SELECT 1 FROM whitelist WHERE ip = $1)"
	err := ds.db.Pool.QueryRow(ctx, query, ip).Scan(&exists)
	return exists, err
}

type WhitelistEntry struct {
	IP          string `json:"ip"`
	Description string `json:"description"`
	Timestamp   string `json:"timestamp"`
}

func (ds *DefenseSystem) GetWhitelist(ctx context.Context) ([]WhitelistEntry, error) {
	query := "SELECT ip, description, timestamp FROM whitelist ORDER BY timestamp DESC"
	rows, err := ds.db.Pool.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []WhitelistEntry
	for rows.Next() {
		var entry WhitelistEntry
		var t time.Time
		if err := rows.Scan(&entry.IP, &entry.Description, &t); err != nil {
			return nil, err
		}
		entry.Timestamp = t.UTC().Format("2006-01-02 15:04:05 UTC")
		list = append(list, entry)
	}
	return list, nil
}

func (ds *DefenseSystem) AddToWhitelist(ctx context.Context, ip, desc string) error {
	target, err := NormalizeTarget(ip)
	if err != nil {
		return err
	}
	query := "INSERT INTO whitelist (ip, description, timestamp) VALUES ($1, $2, $3) ON CONFLICT (ip) DO NOTHING"
	if _, err := ds.db.Pool.Exec(ctx, query, target, desc, time.Now().UTC()); err != nil {
		return err
	}
	ds.mu.Lock()
	ds.whitelist[target] = struct{}{}
	delete(ds.hits, target)
	ds.mu.Unlock()
	return nil
}

func (ds *DefenseSystem) DeleteFromWhitelist(ctx context.Context, ip string) (bool, error) {
	query := "DELETE FROM whitelist WHERE ip = $1"
	tag, err := ds.db.Pool.Exec(ctx, query, ip)
	if err != nil {
		return false, err
	}
	ds.mu.Lock()
	delete(ds.whitelist, ip)
	ds.mu.Unlock()
	return tag.RowsAffected() > 0, nil
}

type BlacklistEntry struct {
	IP          string `json:"ip"`
	Description string `json:"description"`
	Timestamp   string `json:"timestamp"`
	// ExpiresAt is empty for permanent (manual) bans.
	ExpiresAt string `json:"expires_at"`
}

func (ds *DefenseSystem) GetBlacklist(ctx context.Context) ([]BlacklistEntry, error) {
	query := `SELECT ip, description, timestamp, expires_at FROM blacklist
		WHERE expires_at IS NULL OR expires_at > NOW()
		ORDER BY timestamp DESC`
	rows, err := ds.db.Pool.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []BlacklistEntry
	for rows.Next() {
		var entry BlacklistEntry
		var t time.Time
		var exp *time.Time
		if err := rows.Scan(&entry.IP, &entry.Description, &t, &exp); err != nil {
			return nil, err
		}
		entry.Timestamp = t.UTC().Format("2006-01-02 15:04:05 UTC")
		if exp != nil {
			entry.ExpiresAt = exp.UTC().Format("2006-01-02 15:04:05 UTC")
		}
		list = append(list, entry)
	}
	return list, nil
}

// AddToBlacklist adds a permanent (manual) ban. A manual ban on a target that
// already has an automated ban turns it into a permanent one.
func (ds *DefenseSystem) AddToBlacklist(ctx context.Context, ip, desc string) error {
	target, err := NormalizeTarget(ip)
	if err != nil {
		return err
	}
	query := `INSERT INTO blacklist (ip, description, timestamp, expires_at) VALUES ($1, $2, $3, NULL)
		ON CONFLICT (ip) DO UPDATE SET description = EXCLUDED.description, expires_at = NULL`
	if _, err := ds.db.Pool.Exec(ctx, query, target, desc, time.Now().UTC()); err != nil {
		return err
	}
	ds.mu.Lock()
	ds.blocked[target] = time.Time{}
	ds.setBlockedLocked(ds.blocked)
	ds.mu.Unlock()
	ds.requestSync()
	return nil
}

func (ds *DefenseSystem) DeleteFromBlacklist(ctx context.Context, ip string) (bool, error) {
	keys := []string{ip}
	if t, err := NormalizeTarget(ip); err == nil && t != ip {
		keys = append(keys, t)
	}
	tag, err := ds.db.Pool.Exec(ctx, "DELETE FROM blacklist WHERE ip = ANY($1)", keys)
	if err != nil {
		return false, err
	}
	ds.mu.Lock()
	for _, k := range keys {
		delete(ds.blocked, k)
		delete(ds.hits, k)
	}
	ds.setBlockedLocked(ds.blocked)
	ds.mu.Unlock()
	ds.requestSync()
	return tag.RowsAffected() > 0, nil
}

// IsAutoBlacklistEnabled reads the admin setting. Missing or unreadable means
// disabled.
func (ds *DefenseSystem) IsAutoBlacklistEnabled(ctx context.Context) bool {
	var val string
	query := "SELECT setting_value FROM system_settings WHERE setting_key = 'auto_blacklist_enabled'"
	if err := ds.db.Pool.QueryRow(ctx, query).Scan(&val); err != nil {
		return false
	}
	return val == "true"
}

// RecordSuspiciousEvent counts a suspicious event from ip and bans it once the
// configured threshold is reached inside the window. Event types that are not
// suspicious are ignored. It never touches the database on the hot path.
func (ds *DefenseSystem) RecordSuspiciousEvent(ip, eventType string) {
	if !IsSuspiciousEventType(eventType) {
		return
	}
	ip = normalizePeer(ip)
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.IsLoopback() || addr.IsUnspecified() {
		return
	}

	now := time.Now()
	ds.mu.Lock()
	if !ds.autoEnabled {
		ds.mu.Unlock()
		return
	}
	if _, ok := ds.whitelist[ip]; ok {
		ds.mu.Unlock()
		return
	}
	if exp, ok := ds.blocked[ip]; ok && (exp.IsZero() || exp.After(now)) {
		ds.mu.Unlock()
		return
	}

	cutoff := now.Add(-ds.cfg.Window)
	h := ds.hits[ip][:0]
	for _, t := range ds.hits[ip] {
		if t.After(cutoff) {
			h = append(h, t)
		}
	}
	h = append(h, now)

	if len(h) < ds.cfg.Threshold {
		ds.hits[ip] = h
		ds.mu.Unlock()
		return
	}

	delete(ds.hits, ip)
	expires := now.Add(ds.cfg.TTL)
	ds.blocked[ip] = expires
	ban := ds.banFn
	ds.mu.Unlock()

	log.Printf("[DEFENSE] Auto-ban %s: %d suspicious events in %s (ban until %s)\n",
		ip, len(h), ds.cfg.Window, expires.UTC().Format(time.RFC3339))
	go ban(ip, expires)
}

func (ds *DefenseSystem) persistAutoBan(ip string, expires time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	desc := "Automated ban: repeated credential/abuse attempts"
	// Never downgrade an existing permanent ban to a temporary one.
	query := `INSERT INTO blacklist (ip, description, timestamp, expires_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (ip) DO UPDATE SET description = EXCLUDED.description,
			timestamp = EXCLUDED.timestamp, expires_at = EXCLUDED.expires_at
		WHERE blacklist.expires_at IS NOT NULL`
	if _, err := ds.db.Pool.Exec(ctx, query, ip, desc, time.Now().UTC(), expires.UTC()); err != nil {
		log.Printf("[DEFENSE] Failed to persist auto-ban for %s: %v\n", ip, err)
	}
	ds.requestSync()
}

func (ds *DefenseSystem) pruneHits(now time.Time) {
	cutoff := now.Add(-ds.cfg.Window)
	ds.mu.Lock()
	defer ds.mu.Unlock()
	for ip, h := range ds.hits {
		if len(h) == 0 || !h[len(h)-1].After(cutoff) {
			delete(ds.hits, ip)
		}
	}
}
