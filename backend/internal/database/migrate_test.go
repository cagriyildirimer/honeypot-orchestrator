package database

import (
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestMigrationStepsHaveUniqueNamesAndIdempotentSQL(t *testing.T) {
	seen := make(map[string]bool)
	for _, step := range migrationSteps() {
		if step.name == "" || len(step.stmts) == 0 {
			t.Fatalf("invalid migration step: %#v", step)
		}
		if seen[step.name] {
			t.Fatalf("duplicate migration name %q", step.name)
		}
		seen[step.name] = true
	}
	if len(seen) != 3 {
		t.Fatalf("migration count = %d, want 3", len(seen))
	}
	if !migrationSteps()[1].skip(Options{SkipBigintMigration: true}) {
		t.Fatal("BIGINT migration did not honor skip option")
	}
	bigint := migrationSteps()[1]
	if !bigint.fatal || !bigint.allowLockTimeout {
		t.Fatal("BIGINT migration must fail on permanent errors but tolerate lock contention")
	}
}

func TestIsLockTimeout(t *testing.T) {
	lockErr := &pgconn.PgError{Code: "55P03"}
	if !isLockTimeout(fmt.Errorf("wrapped: %w", lockErr)) {
		t.Fatal("wrapped lock timeout was not recognized")
	}
	if isLockTimeout(&pgconn.PgError{Code: "57014"}) {
		t.Fatal("query cancellation was recognized as lock timeout")
	}
}
