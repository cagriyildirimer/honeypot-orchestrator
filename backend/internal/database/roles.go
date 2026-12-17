package database

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DecoyRole is the database role of the decoy nodes. The decoys face the
// attacker, so they get the least the job needs: append events and TTY
// recordings, read the ban lists and a few settings, record auto-bans and
// their running state. They cannot read events, panel users or sessions,
// cannot change or delete logged evidence, and cannot run DDL. A full
// compromise of a decoy process therefore cannot erase its own trail or
// take over the panel.
const DecoyRole = "honeypot_decoy"

// decoySettingsInsertable are the system_settings rows the decoy role may
// create when missing (first boot seeds); of these it may only update
// orchestrator_running. Enforced with row-level security.
const decoySettingsInsertable = "'orchestrator_running', 'orchestrator_state', 'breadcrumb_seed'"

var decoyPasswordRe = regexp.MustCompile(`^[A-Za-z0-9_\-]{16,128}$`)

// ErrSchemaNotReady means a no-migrate node connected before the schema
// (and its role grants) were created by a migrating node.
var ErrSchemaNotReady = errors.New("database schema not initialised yet (waiting for the panel node to migrate)")

func ensureDecoyRole(ctx context.Context, conn *pgx.Conn, password string) error {
	if !decoyPasswordRe.MatchString(password) {
		return fmt.Errorf("decoy DB password must be 16-128 characters of [A-Za-z0-9_-]")
	}
	stmts := []string{
		`DO $$ BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '` + DecoyRole + `') THEN
				CREATE ROLE ` + DecoyRole + ` LOGIN;
			END IF;
		END $$`,
		// The password is validated above to a quote-free character set.
		`ALTER ROLE ` + DecoyRole + ` WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 32 PASSWORD '` + password + `'`,
		`REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ` + DecoyRole,
		`REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM ` + DecoyRole,
		`REVOKE CREATE ON SCHEMA public FROM ` + DecoyRole,
		`GRANT USAGE ON SCHEMA public TO ` + DecoyRole,
		`GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO ` + DecoyRole,
		// INSERT ... RETURNING id needs SELECT on the id column only.
		`GRANT INSERT, SELECT (id) ON events, tty_recordings TO ` + DecoyRole,
		`GRANT SELECT ON whitelist, schema_migrations TO ` + DecoyRole,
		`GRANT SELECT, INSERT, UPDATE ON blacklist TO ` + DecoyRole,
		`GRANT SELECT, INSERT, UPDATE ON system_settings TO ` + DecoyRole,
		// Row-level security only binds non-owners: the panel role (table
		// owner) is unaffected.
		`ALTER TABLE system_settings ENABLE ROW LEVEL SECURITY`,
		`DROP POLICY IF EXISTS decoy_read ON system_settings`,
		`DROP POLICY IF EXISTS decoy_insert ON system_settings`,
		`DROP POLICY IF EXISTS decoy_update ON system_settings`,
		`CREATE POLICY decoy_read ON system_settings FOR SELECT TO ` + DecoyRole + ` USING (true)`,
		`CREATE POLICY decoy_insert ON system_settings FOR INSERT TO ` + DecoyRole + ` WITH CHECK (setting_key IN (` + decoySettingsInsertable + `))`,
		`CREATE POLICY decoy_update ON system_settings FOR UPDATE TO ` + DecoyRole + ` USING (setting_key = 'orchestrator_running') WITH CHECK (setting_key = 'orchestrator_running')`,
	}
	for _, q := range stmts {
		if _, err := conn.Exec(ctx, q); err != nil {
			return fmt.Errorf("decoy role: %w", err)
		}
	}
	return nil
}

// checkSchema verifies that a no-migrate node can see the schema.
func checkSchema(ctx context.Context, pool *pgxpool.Pool) error {
	var n int
	if err := pool.QueryRow(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&n); err != nil {
		return fmt.Errorf("%w: %v", ErrSchemaNotReady, err)
	}
	return nil
}
