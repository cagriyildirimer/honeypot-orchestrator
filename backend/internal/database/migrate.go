package database

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
)

// schemaLockKey serialises schema migration across nodes (web, ti, decoy all
// connect to the same database). ASCII "HoneyPot".
const schemaLockKey int64 = 0x486F6E6579506F74

// ddlLockTimeout bounds how long a base-schema statement may wait for a table
// lock. bigintLockTimeout is shorter because a queued ACCESS EXCLUSIVE request
// blocks every new reader and writer of events while it waits.
const (
	ddlLockTimeout     = "30s"
	bigintLockTimeout  = "5s"
	bigintLockAttempts = 3
)

// baseSchema is idempotent DDL executed on every start.
var baseSchema = []string{
	`CREATE TABLE IF NOT EXISTS events (
		id BIGSERIAL PRIMARY KEY,
		timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		service VARCHAR(255) NOT NULL,
		event_type VARCHAR(255) NOT NULL,
		src_ip VARCHAR(255),
		src_port INTEGER,
		summary TEXT,
		details JSONB
	);`,
	`CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);`,
	`CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);`,
	`CREATE INDEX IF NOT EXISTS idx_events_service ON events(service);`,
	`CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type);`,
	// Attacker session tracking. Adding a nullable column without a default
	// is a catalog-only change; the index is built CONCURRENTLY so a large
	// events table keeps accepting writes. A build that failed half-way
	// leaves an INVALID index behind, which is dropped and rebuilt.
	`ALTER TABLE events ADD COLUMN IF NOT EXISTS session_id VARCHAR(32);`,
	sqlDropInvalidSessionIndex,
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_events_session_id ON events(session_id) WHERE session_id IS NOT NULL;`,
	// Keystroke-level recordings of interactive shells (asciicast v2, gzip).
	`CREATE TABLE IF NOT EXISTS tty_recordings (
		id BIGSERIAL PRIMARY KEY,
		session_id VARCHAR(32) NOT NULL,
		channel INTEGER NOT NULL DEFAULT 0,
		service VARCHAR(255) NOT NULL,
		src_ip VARCHAR(255),
		started_at TIMESTAMPTZ NOT NULL,
		duration_ms BIGINT NOT NULL DEFAULT 0,
		width INTEGER NOT NULL DEFAULT 80,
		height INTEGER NOT NULL DEFAULT 24,
		bytes_in BIGINT NOT NULL DEFAULT 0,
		bytes_out BIGINT NOT NULL DEFAULT 0,
		truncated BOOLEAN NOT NULL DEFAULT FALSE,
		cast_gz BYTEA NOT NULL
	);`,
	`CREATE INDEX IF NOT EXISTS idx_tty_recordings_session ON tty_recordings(session_id);`,
	`CREATE INDEX IF NOT EXISTS idx_tty_recordings_started ON tty_recordings(started_at);`,
	`CREATE TABLE IF NOT EXISTS users (
		id SERIAL PRIMARY KEY,
		username VARCHAR(255) UNIQUE NOT NULL,
		password_hash VARCHAR(255) NOT NULL,
		role VARCHAR(255) NOT NULL DEFAULT 'viewer'
	);`,
	`CREATE TABLE IF NOT EXISTS sessions (
		session_id VARCHAR(255) PRIMARY KEY,
		username VARCHAR(255) NOT NULL,
		role VARCHAR(255) NOT NULL DEFAULT 'viewer',
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);`,
	// Session revocation deletes by username.
	`CREATE INDEX IF NOT EXISTS idx_sessions_username ON sessions(username);`,
	`CREATE TABLE IF NOT EXISTS whitelist (
		id SERIAL PRIMARY KEY,
		ip VARCHAR(255) UNIQUE NOT NULL,
		description VARCHAR(255),
		timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);`,
	`CREATE TABLE IF NOT EXISTS blacklist (
		id SERIAL PRIMARY KEY,
		ip VARCHAR(255) UNIQUE NOT NULL,
		description VARCHAR(255),
		timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);`,
	`CREATE TABLE IF NOT EXISTS threat_intel_cache (
		ip VARCHAR(255) PRIMARY KEY,
		data JSONB NOT NULL,
		updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);`,
	`CREATE TABLE IF NOT EXISTS system_settings (
		setting_key VARCHAR(255) PRIMARY KEY,
		setting_value TEXT NOT NULL,
		updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);`,
	`CREATE TABLE IF NOT EXISTS audit_logs (
		id SERIAL PRIMARY KEY,
		timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		username VARCHAR(255) NOT NULL,
		action VARCHAR(255) NOT NULL,
		details TEXT
	);`,
	`CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp DESC);`,
	// NULL expires_at = permanent (manual) ban; automated bans carry a TTL.
	`ALTER TABLE blacklist ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;`,
	`CREATE TABLE IF NOT EXISTS schema_migrations (
		name VARCHAR(255) PRIMARY KEY,
		applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);`,
}

// sqlDropInvalidSessionIndex removes idx_events_session_id when an earlier
// CREATE INDEX CONCURRENTLY was interrupted and left it INVALID.
const sqlDropInvalidSessionIndex = `
DO $$
BEGIN
	IF EXISTS (
		SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
		WHERE c.relname = 'idx_events_session_id' AND NOT i.indisvalid
	) THEN
		DROP INDEX idx_events_session_id;
	END IF;
END
$$;`

// sqlSystemSettingsText widens a legacy VARCHAR(255) setting_value. Guarded,
// so it neither fails nor takes a lock when the column is already TEXT.
const sqlSystemSettingsText = `
DO $$
BEGIN
	IF EXISTS (
		SELECT 1 FROM pg_attribute
		WHERE attrelid = 'system_settings'::regclass AND attname = 'setting_value'
		  AND atttypid <> 'text'::regtype AND NOT attisdropped
	) THEN
		ALTER TABLE system_settings ALTER COLUMN setting_value TYPE TEXT;
	END IF;
END
$$;`

// sqlEventsIDBigint converts events.id from INTEGER (SERIAL) to BIGINT. On an
// existing table this rewrites the table and its indexes under an ACCESS
// EXCLUSIVE lock. It is a no-op when the column is already BIGINT.
const sqlEventsIDBigint = `
DO $$
BEGIN
	IF EXISTS (
		SELECT 1 FROM pg_attribute
		WHERE attrelid = 'events'::regclass AND attname = 'id'
		  AND atttypid = 'integer'::regtype AND NOT attisdropped
	) THEN
		ALTER TABLE events ALTER COLUMN id TYPE BIGINT;
	END IF;
END
$$;`

// sqlEventsSeqBigint widens the SERIAL sequence. Its MAXVALUE moves to the
// bigint maximum automatically because it was at the integer maximum.
const sqlEventsSeqBigint = `
DO $$
DECLARE
	seq_name text := pg_get_serial_sequence('events', 'id');
BEGIN
	IF seq_name IS NOT NULL AND EXISTS (
		SELECT 1 FROM pg_sequence
		WHERE seqrelid = seq_name::regclass AND seqtypid = 'integer'::regtype
	) THEN
		EXECUTE format('ALTER SEQUENCE %s AS BIGINT', seq_name);
	END IF;
END
$$;`

// sqlLegacyPayloadFilename is a one-off data fix (previously run, unguarded,
// on every start).
const sqlLegacyPayloadFilename = `
UPDATE events
SET details = jsonb_set(details, '{filename}', '"http_payload.txt"'::jsonb)
WHERE event_type = 'captured_payload'
  AND details->>'filename' IN ('http exploit', 'http_exploit', 'http_exploit.bin');`

// migrationStep is a one-off change recorded in schema_migrations. Every
// step's SQL must itself be idempotent: the record is a fast path, not the
// only guard (e.g. the record table can be wiped by hand).
type migrationStep struct {
	name             string
	stmts            []string
	fatal            bool   // abort startup on failure
	allowLockTimeout bool   // lock contention may defer this step to next start
	lockTimeout      string // SET LOCAL lock_timeout for the step
	attempts         int    // retries on lock timeout
	skip             func(Options) bool
	before           func(ctx context.Context, conn *pgx.Conn) // optional logging hook
}

func migrationSteps() []migrationStep {
	return []migrationStep{
		{
			name:        "0001_system_settings_value_text",
			stmts:       []string{sqlSystemSettingsText},
			fatal:       true,
			lockTimeout: ddlLockTimeout,
			attempts:    1,
		},
		{
			name:             "0002_events_id_bigint",
			stmts:            []string{sqlEventsIDBigint, sqlEventsSeqBigint},
			fatal:            true,
			allowLockTimeout: true,
			lockTimeout:      bigintLockTimeout,
			attempts:         bigintLockAttempts,
			skip:             func(o Options) bool { return o.SkipBigintMigration },
			before:           logBigintEstimate,
		},
		{
			name:        "0003_legacy_payload_filename",
			stmts:       []string{sqlLegacyPayloadFilename},
			fatal:       false,
			lockTimeout: ddlLockTimeout,
			attempts:    1,
		},
	}
}

func logBigintEstimate(ctx context.Context, conn *pgx.Conn) {
	var isInt bool
	err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_attribute
		WHERE attrelid = 'events'::regclass AND attname = 'id' AND atttypid = 'integer'::regtype AND NOT attisdropped)`).Scan(&isInt)
	if err != nil || !isInt {
		return
	}
	var rows int64
	_ = conn.QueryRow(ctx, "SELECT GREATEST(reltuples, 0)::bigint FROM pg_class WHERE oid = 'events'::regclass").Scan(&rows)
	log.Printf("[DB] Migrating events.id INTEGER -> BIGINT (~%d rows). This rewrites the table under an exclusive lock; event writes wait until it finishes. Set HONEYPOT_DB_SKIP_BIGINT_MIGRATION=true to defer it to a maintenance window.\n", rows)
}

// migrate runs the schema on a dedicated connection without statement_timeout
// (the shared pool has one) and under a cluster-wide advisory lock.
func migrate(ctx context.Context, connCfg *pgx.ConnConfig, opts Options) error {
	cfg := connCfg.Copy()
	cfg.RuntimeParams["statement_timeout"] = "0"
	cfg.RuntimeParams["application_name"] = "honeypot-migrate"

	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("migration connection: %w", err)
	}
	// Closing the connection also releases the session-level advisory lock.
	defer conn.Close(context.Background())

	// Wait as long as another node needs (ctx still bounds the wait).
	if _, err := conn.Exec(ctx, "SET lock_timeout = 0"); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", schemaLockKey); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}
	if _, err := conn.Exec(ctx, "SET lock_timeout = '"+ddlLockTimeout+"'"); err != nil {
		return err
	}

	for _, q := range baseSchema {
		if _, err := conn.Exec(ctx, q); err != nil {
			return err
		}
	}

	for _, step := range migrationSteps() {
		if err := runStep(ctx, conn, step, opts); err != nil {
			if step.fatal && !(step.allowLockTimeout && isLockTimeout(err)) {
				return fmt.Errorf("migration %s: %w", step.name, err)
			}
			log.Printf("[DB] Migration %s failed, will retry on next start: %v\n", step.name, err)
		}
	}
	if opts.DecoyRolePassword != "" {
		// Re-applied on every start so grants follow new tables.
		if err := ensureDecoyRole(ctx, conn, opts.DecoyRolePassword); err != nil {
			return err
		}
	}
	return nil
}

func runStep(ctx context.Context, conn *pgx.Conn, step migrationStep, opts Options) error {
	var done bool
	if err := conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE name = $1)", step.name).Scan(&done); err != nil {
		return err
	}
	if done {
		return nil
	}
	if step.skip != nil && step.skip(opts) {
		log.Printf("[DB] Migration %s skipped by configuration.\n", step.name)
		return nil
	}
	if step.before != nil {
		step.before(ctx, conn)
	}

	attempts := step.attempts
	if attempts < 1 {
		attempts = 1
	}
	var err error
	for i := 1; i <= attempts; i++ {
		started := time.Now()
		err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if step.lockTimeout != "" {
				if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout = '"+step.lockTimeout+"'"); err != nil {
					return err
				}
			}
			for _, q := range step.stmts {
				if _, err := tx.Exec(ctx, q); err != nil {
					return err
				}
			}
			_, err := tx.Exec(ctx, "INSERT INTO schema_migrations (name) VALUES ($1) ON CONFLICT (name) DO NOTHING", step.name)
			return err
		})
		if err == nil {
			if d := time.Since(started); d > time.Second {
				log.Printf("[DB] Migration %s applied in %s.\n", step.name, d.Round(time.Millisecond))
			}
			return nil
		}
		if !isLockTimeout(err) || i == attempts {
			break
		}
		log.Printf("[DB] Migration %s could not get its lock (attempt %d/%d), retrying...\n", step.name, i, attempts)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return err
}

// isLockTimeout matches SQLSTATE 55P03 (lock_not_available).
func isLockTimeout(err error) bool {
	var pgErr interface{ SQLState() string }
	return errors.As(err, &pgErr) && pgErr.SQLState() == "55P03"
}
