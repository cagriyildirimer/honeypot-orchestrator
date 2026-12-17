package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Event struct {
	ID        int64           `json:"id"`
	Timestamp time.Time       `json:"timestamp"`
	Service   string          `json:"service"`
	EventType string          `json:"event_type"`
	SrcIP     *string         `json:"src_ip"`
	SrcPort   *int            `json:"src_port"`
	Summary   *string         `json:"summary"`
	Details   json.RawMessage `json:"details"`
	// SessionID links the events of one attacker connection (TCP only).
	SessionID *string `json:"session_id,omitempty"`
}

// DB bundles two connection pools:
//
//   - Pool serves the API, analytics, sessions, settings and defense sync. Every
//     connection carries statement_timeout so a slow analytics query cannot pin
//     a connection (or the pool) indefinitely.
//   - IngestPool is a small dedicated pool used only for event writes, so the
//     logger never queues behind dashboard queries during an attack.
type DB struct {
	Pool       *pgxpool.Pool
	IngestPool *pgxpool.Pool
}

// Options tunes the pools. Zero values mean "use the default", except
// StatementTimeout where 0 disables the timeout.
type Options struct {
	MaxConns         int32
	IngestMaxConns   int32
	StatementTimeout time.Duration
	// MigrationTimeout bounds schema migration (which may rewrite big tables).
	MigrationTimeout time.Duration
	// SkipBigintMigration defers the events.id INT -> BIGINT rewrite.
	SkipBigintMigration bool
	// NoMigrate is for least-privilege nodes (the decoys): they never run
	// DDL and only check that the schema is there.
	NoMigrate bool
	// DecoyRolePassword, when set on a migrating node, creates or updates
	// the insert-only DecoyRole the decoy nodes log in with.
	DecoyRolePassword string
}

const (
	DefaultMaxConns         int32 = 20
	DefaultIngestMaxConns   int32 = 4
	DefaultStatementTimeout       = 15 * time.Second
	DefaultMigrationTimeout       = 2 * time.Hour
	pingTimeout                   = 10 * time.Second
)

// DefaultOptions returns the options used by Connect.
func DefaultOptions() Options {
	return Options{
		IngestMaxConns:   DefaultIngestMaxConns,
		StatementTimeout: DefaultStatementTimeout,
		MigrationTimeout: DefaultMigrationTimeout,
	}
}

// Connect opens the pools with DefaultOptions and migrates the schema.
func Connect(ctx context.Context, connStr string) (*DB, error) {
	return ConnectWithOptions(ctx, connStr, DefaultOptions())
}

// buildPoolConfigs derives the shared and ingest pool configurations.
// pool_max_conns in the URL is honoured unless opts.MaxConns overrides it.
func buildPoolConfigs(connStr string, opts Options) (*pgxpool.Config, *pgxpool.Config, error) {
	mainCfg, err := pgxpool.ParseConfig(connStr)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to parse database connection string: %w", err)
	}
	ingestCfg, err := pgxpool.ParseConfig(connStr)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to parse database connection string: %w", err)
	}

	switch {
	case opts.MaxConns > 0:
		mainCfg.MaxConns = opts.MaxConns
	case !strings.Contains(connStr, "pool_max_conns"):
		mainCfg.MaxConns = DefaultMaxConns
	}
	mainCfg.MinConns = 2
	if mainCfg.MinConns > mainCfg.MaxConns {
		mainCfg.MinConns = mainCfg.MaxConns
	}
	mainCfg.MaxConnIdleTime = 30 * time.Minute
	// Options own this setting. In particular, zero must disable a timeout
	// supplied in the connection string as documented by Options.
	delete(mainCfg.ConnConfig.RuntimeParams, "statement_timeout")
	if opts.StatementTimeout > 0 {
		ms := opts.StatementTimeout.Milliseconds()
		if ms < 1 {
			ms = 1
		}
		mainCfg.ConnConfig.RuntimeParams["statement_timeout"] = strconv.FormatInt(ms, 10)
	}
	if _, ok := mainCfg.ConnConfig.RuntimeParams["application_name"]; !ok {
		mainCfg.ConnConfig.RuntimeParams["application_name"] = "honeypot-api"
	}

	ingestMax := opts.IngestMaxConns
	if ingestMax <= 0 {
		ingestMax = DefaultIngestMaxConns
	}
	ingestCfg.MaxConns = ingestMax
	ingestCfg.MinConns = 1
	ingestCfg.MaxConnIdleTime = 30 * time.Minute
	// Ingest is bounded by the logger's per-batch context deadline instead of
	// statement_timeout, so a COPY is never cut mid-way by a server setting.
	delete(ingestCfg.ConnConfig.RuntimeParams, "statement_timeout")
	if _, ok := ingestCfg.ConnConfig.RuntimeParams["application_name"]; !ok {
		ingestCfg.ConnConfig.RuntimeParams["application_name"] = "honeypot-ingest"
	}
	return mainCfg, ingestCfg, nil
}

// ConnectWithOptions opens both pools and migrates the schema. ctx bounds the
// whole call; ping and migration additionally get their own timeouts.
func ConnectWithOptions(ctx context.Context, connStr string, opts Options) (*DB, error) {
	mainCfg, ingestCfg, err := buildPoolConfigs(connStr, opts)
	if err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, mainCfg)
	if err != nil {
		return nil, fmt.Errorf("unable to connect to database: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, pingTimeout)
	err = pool.Ping(pingCtx)
	cancel()
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("database ping failed: %w", err)
	}

	ingest, err := pgxpool.NewWithConfig(ctx, ingestCfg)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("unable to create ingest pool: %w", err)
	}

	db := &DB{Pool: pool, IngestPool: ingest}

	if opts.NoMigrate {
		if err := checkSchema(ctx, pool); err != nil {
			db.Close()
			return nil, err
		}
		return db, nil
	}

	migTimeout := opts.MigrationTimeout
	if migTimeout <= 0 {
		migTimeout = DefaultMigrationTimeout
	}
	migCtx, cancel := context.WithTimeout(ctx, migTimeout)
	defer cancel()
	if err := migrate(migCtx, mainCfg.ConnConfig, opts); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to initialize database schema: %w", err)
	}

	return db, nil
}

func (db *DB) Close() {
	if db == nil {
		return
	}
	if db.IngestPool != nil {
		db.IngestPool.Close()
	}
	if db.Pool != nil {
		db.Pool.Close()
	}
}

// ingest returns the pool used for event writes.
func (db *DB) ingest() *pgxpool.Pool {
	if db.IngestPool != nil {
		return db.IngestPool
	}
	return db.Pool
}

func (db *DB) InsertEvent(ctx context.Context, evt *Event) error {
	query := `
		INSERT INTO events (timestamp, service, event_type, src_ip, src_port, summary, details, session_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id
	`
	var detailsVal interface{}
	if len(evt.Details) > 0 {
		detailsVal = evt.Details
	} else {
		detailsVal = nil
	}

	err := db.ingest().QueryRow(ctx, query,
		evt.Timestamp,
		evt.Service,
		evt.EventType,
		evt.SrcIP,
		evt.SrcPort,
		evt.Summary,
		detailsVal,
		evt.SessionID,
	).Scan(&evt.ID)

	return err
}

func (db *DB) InsertEventsBatch(ctx context.Context, events []*Event) error {
	if len(events) == 0 {
		return nil
	}
	if len(events) == 1 {
		return db.InsertEvent(ctx, events[0])
	}

	entries := make([][]interface{}, len(events))
	for i, evt := range events {
		var detailsVal interface{}
		if len(evt.Details) > 0 {
			detailsVal = evt.Details
		} else {
			detailsVal = nil
		}
		entries[i] = []interface{}{
			evt.Timestamp,
			evt.Service,
			evt.EventType,
			evt.SrcIP,
			evt.SrcPort,
			evt.Summary,
			detailsVal,
			evt.SessionID,
		}
	}

	_, err := db.ingest().CopyFrom(
		ctx,
		pgx.Identifier{"events"},
		[]string{"timestamp", "service", "event_type", "src_ip", "src_port", "summary", "details", "session_id"},
		pgx.CopyFromRows(entries),
	)
	return err
}

type User struct {
	ID           int    `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	Role         string `json:"role"`
}

type Session struct {
	SessionID string    `json:"session_id"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

// SessionTTL is the absolute lifetime of a dashboard session.
const SessionTTL = 24 * time.Hour

// ErrSessionExpired is returned by GetSession for sessions older than SessionTTL.
var ErrSessionExpired = errors.New("session expired")

func (db *DB) GetUser(ctx context.Context, username string) (*User, error) {
	query := "SELECT id, username, password_hash, role FROM users WHERE username = $1"
	u := &User{}
	err := db.Pool.QueryRow(ctx, query, username).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role)
	if err != nil {
		return nil, err
	}
	return u, nil
}

// SaveUser upserts a user. Prefer CreateUser / UpdateUserPassword /
// UpdateUserRole, which do not resurrect concurrently deleted users and which
// revoke sessions.
func (db *DB) SaveUser(ctx context.Context, username, passwordHash, role string) error {
	query := `
		INSERT INTO users (username, password_hash, role)
		VALUES ($1, $2, $3)
		ON CONFLICT (username) DO UPDATE
		SET password_hash = EXCLUDED.password_hash, role = EXCLUDED.role
	`
	_, err := db.Pool.Exec(ctx, query, username, passwordHash, role)
	return err
}

// CreateUser inserts a new user and reports whether it was created (false if
// the username already exists).
func (db *DB) CreateUser(ctx context.Context, username, passwordHash, role string) (bool, error) {
	tag, err := db.Pool.Exec(ctx,
		`INSERT INTO users (username, password_hash, role) VALUES ($1, $2, $3) ON CONFLICT (username) DO NOTHING`,
		username, passwordHash, role)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// revokeSessionsTx deletes every session of username except keepSessionID
// (pass "" to revoke all).
func revokeSessionsTx(ctx context.Context, tx pgx.Tx, username, keepSessionID string) error {
	_, err := tx.Exec(ctx, "DELETE FROM sessions WHERE username = $1 AND session_id <> $2", username, keepSessionID)
	return err
}

// UpdateUserPassword changes the password hash and, in the same transaction,
// revokes all sessions of the user except keepSessionID. Returns
// pgx.ErrNoRows if the user does not exist.
func (db *DB) UpdateUserPassword(ctx context.Context, username, passwordHash, keepSessionID string) error {
	return pgx.BeginFunc(ctx, db.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE users SET password_hash = $2 WHERE username = $1", username, passwordHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return revokeSessionsTx(ctx, tx, username, keepSessionID)
	})
}

// ReplacePasswordHash swaps oldHash for newHash only if the stored hash is
// still oldHash (compare-and-swap, safe when several nodes start at once) and
// revokes all sessions of the user. Reports whether the swap happened.
func (db *DB) ReplacePasswordHash(ctx context.Context, username, oldHash, newHash string) (bool, error) {
	swapped := false
	err := pgx.BeginFunc(ctx, db.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE users SET password_hash = $3 WHERE username = $1 AND password_hash = $2", username, oldHash, newHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		swapped = true
		return revokeSessionsTx(ctx, tx, username, "")
	})
	return swapped, err
}

// UpdateUserRole changes the role and revokes all sessions of the user except
// keepSessionID, in one transaction. Returns pgx.ErrNoRows for unknown users.
func (db *DB) UpdateUserRole(ctx context.Context, username, role, keepSessionID string) error {
	return pgx.BeginFunc(ctx, db.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE users SET role = $2 WHERE username = $1", username, role)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return revokeSessionsTx(ctx, tx, username, keepSessionID)
	})
}

// DeleteUser removes the user and all of its sessions in one transaction.
func (db *DB) DeleteUser(ctx context.Context, username string) error {
	return pgx.BeginFunc(ctx, db.Pool, func(tx pgx.Tx) error {
		if err := revokeSessionsTx(ctx, tx, username, ""); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM users WHERE username = $1", username)
		return err
	})
}

// DeleteUserSessions revokes every session of username except keepSessionID.
func (db *DB) DeleteUserSessions(ctx context.Context, username, keepSessionID string) error {
	_, err := db.Pool.Exec(ctx, "DELETE FROM sessions WHERE username = $1 AND session_id <> $2", username, keepSessionID)
	return err
}

func (db *DB) GetAllUsers(ctx context.Context) ([]*User, error) {
	query := "SELECT id, username, role FROM users ORDER BY id"
	rows, err := db.Pool.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []*User
	for rows.Next() {
		u := &User{}
		if err := rows.Scan(&u.ID, &u.Username, &u.Role); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

// GetSession returns a live session. The role is read from the users table on
// every call (sessions.role is only a historical copy), so a demoted or
// deleted user loses access immediately.
func (db *DB) GetSession(ctx context.Context, sessionID string) (*Session, error) {
	query := `
		SELECT s.session_id, s.username, u.role, s.created_at
		FROM sessions s
		JOIN users u ON u.username = s.username
		WHERE s.session_id = $1`
	s := &Session{}
	err := db.Pool.QueryRow(ctx, query, sessionID).Scan(&s.SessionID, &s.Username, &s.Role, &s.CreatedAt)
	if err != nil {
		return nil, err
	}
	if time.Since(s.CreatedAt) > SessionTTL {
		_ = db.DeleteSession(ctx, sessionID)
		return nil, ErrSessionExpired
	}
	return s, nil
}

func (db *DB) SaveSession(ctx context.Context, sessionID, username, role string) error {
	query := `
		INSERT INTO sessions (session_id, username, role, created_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (session_id) DO UPDATE
		SET username = EXCLUDED.username, role = EXCLUDED.role, created_at = EXCLUDED.created_at
	`
	_, err := db.Pool.Exec(ctx, query, sessionID, username, role, time.Now().UTC())
	return err
}

func (db *DB) DeleteSession(ctx context.Context, sessionID string) error {
	query := "DELETE FROM sessions WHERE session_id = $1"
	_, err := db.Pool.Exec(ctx, query, sessionID)
	return err
}

func (db *DB) CleanupExpiredSessions(ctx context.Context) error {
	// Also drops sessions whose user no longer exists.
	query := "DELETE FROM sessions WHERE created_at < $1 OR NOT EXISTS (SELECT 1 FROM users u WHERE u.username = sessions.username)"
	_, err := db.Pool.Exec(ctx, query, time.Now().UTC().Add(-SessionTTL))
	return err
}

func (db *DB) GetSystemSetting(ctx context.Context, key string) (string, error) {
	query := "SELECT setting_value FROM system_settings WHERE setting_key = $1"
	var val string
	err := db.Pool.QueryRow(ctx, query, key).Scan(&val)
	return val, err
}

func (db *DB) SaveSystemSetting(ctx context.Context, key, value string) error {
	query := `
		INSERT INTO system_settings (setting_key, setting_value, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (setting_key) DO UPDATE
		SET setting_value = EXCLUDED.setting_value, updated_at = NOW()
	`
	_, err := db.Pool.Exec(ctx, query, key, value)
	return err
}

// EnsureSystemSetting stores value under key unless the key already
// exists, and returns the stored value. Concurrent first-time callers all
// get the same value.
func (db *DB) EnsureSystemSetting(ctx context.Context, key, value string) (string, error) {
	_, err := db.Pool.Exec(ctx, `INSERT INTO system_settings (setting_key, setting_value) VALUES ($1, $2)
		ON CONFLICT (setting_key) DO NOTHING`, key, value)
	if err != nil {
		return "", err
	}
	return db.GetSystemSetting(ctx, key)
}

// ThreatIntelEntry is a cached enrichment result and when it was stored.
type ThreatIntelEntry struct {
	Data      string
	UpdatedAt time.Time
}

func (db *DB) GetThreatIntelBulk(ctx context.Context, ips []string) (map[string]ThreatIntelEntry, error) {
	results := make(map[string]ThreatIntelEntry)
	if len(ips) == 0 {
		return results, nil
	}
	query := "SELECT ip, data, updated_at FROM threat_intel_cache WHERE ip = ANY($1)"
	rows, err := db.Pool.Query(ctx, query, ips)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var ip, data string
		var updated time.Time
		if err := rows.Scan(&ip, &data, &updated); err == nil {
			results[ip] = ThreatIntelEntry{Data: data, UpdatedAt: updated}
		}
	}
	return results, rows.Err()
}

func (db *DB) SaveThreatIntel(ctx context.Context, ip string, dataJSON string) error {
	query := `
		INSERT INTO threat_intel_cache (ip, data, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (ip) DO UPDATE
		SET data = EXCLUDED.data, updated_at = NOW()
	`
	_, err := db.Pool.Exec(ctx, query, ip, dataJSON)
	return err
}

type AuditLogEntry struct {
	ID        int       `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Username  string    `json:"username"`
	Action    string    `json:"action"`
	Details   string    `json:"details"`
}

func (db *DB) SaveAuditLog(ctx context.Context, username, action, details string) error {
	query := `INSERT INTO audit_logs (timestamp, username, action, details) VALUES (NOW(), $1, $2, $3)`
	_, err := db.Pool.Exec(ctx, query, username, action, details)
	return err
}

func (db *DB) GetAuditLogs(ctx context.Context, limit int) ([]AuditLogEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := "SELECT id, timestamp, username, action, COALESCE(details, '') FROM audit_logs ORDER BY timestamp DESC LIMIT $1"
	rows, err := db.Pool.Query(ctx, query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var logs []AuditLogEntry
	for rows.Next() {
		var entry AuditLogEntry
		if err := rows.Scan(&entry.ID, &entry.Timestamp, &entry.Username, &entry.Action, &entry.Details); err != nil {
			return nil, err
		}
		logs = append(logs, entry)
	}
	return logs, rows.Err()
}

// TTYRecording is a keystroke-level recording of one interactive channel.
// CastGz is a gzip-compressed asciicast v2 document.
type TTYRecording struct {
	ID         int64     `json:"id"`
	SessionID  string    `json:"session_id"`
	Channel    int       `json:"channel"`
	Service    string    `json:"service"`
	SrcIP      string    `json:"src_ip"`
	StartedAt  time.Time `json:"started_at"`
	DurationMs int64     `json:"duration_ms"`
	Width      int       `json:"width"`
	Height     int       `json:"height"`
	BytesIn    int64     `json:"bytes_in"`
	BytesOut   int64     `json:"bytes_out"`
	Truncated  bool      `json:"truncated"`
	CastGz     []byte    `json:"-"`
}

// InsertTTYRecording stores a recording on the ingest pool.
func (db *DB) InsertTTYRecording(ctx context.Context, r *TTYRecording) error {
	return db.ingest().QueryRow(ctx, `
		INSERT INTO tty_recordings (session_id, channel, service, src_ip, started_at, duration_ms,
			width, height, bytes_in, bytes_out, truncated, cast_gz)
		VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING id`,
		r.SessionID, r.Channel, r.Service, r.SrcIP, r.StartedAt, r.DurationMs,
		r.Width, r.Height, r.BytesIn, r.BytesOut, r.Truncated, r.CastGz,
	).Scan(&r.ID)
}

// GetTTYRecordings returns the recordings of a session, oldest first. When
// withData is false CastGz is left empty.
func (db *DB) GetTTYRecordings(ctx context.Context, sessionID string, withData bool) ([]*TTYRecording, error) {
	data := "''::bytea"
	if withData {
		data = "cast_gz"
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT id, session_id, channel, service, COALESCE(src_ip, ''), started_at, duration_ms,
			width, height, bytes_in, bytes_out, truncated, `+data+`
		FROM tty_recordings WHERE session_id = $1 ORDER BY started_at, id LIMIT 64`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*TTYRecording
	for rows.Next() {
		r := &TTYRecording{}
		if err := rows.Scan(&r.ID, &r.SessionID, &r.Channel, &r.Service, &r.SrcIP, &r.StartedAt, &r.DurationMs,
			&r.Width, &r.Height, &r.BytesIn, &r.BytesOut, &r.Truncated, &r.CastGz); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
