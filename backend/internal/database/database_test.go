package database

import (
	"testing"
	"time"
)

func TestBuildPoolConfigsSeparatesWorkloads(t *testing.T) {
	mainCfg, ingestCfg, err := buildPoolConfigs(
		"postgres://user:pass@localhost/db?pool_max_conns=7&statement_timeout=9s",
		Options{IngestMaxConns: 3, StatementTimeout: 2500 * time.Millisecond},
	)
	if err != nil {
		t.Fatalf("buildPoolConfigs: %v", err)
	}
	if mainCfg.MaxConns != 7 {
		t.Fatalf("main MaxConns = %d, want URL value 7", mainCfg.MaxConns)
	}
	if mainCfg.ConnConfig.RuntimeParams["statement_timeout"] != "2500" {
		t.Fatalf("main statement_timeout = %q, want 2500ms", mainCfg.ConnConfig.RuntimeParams["statement_timeout"])
	}
	if ingestCfg.MaxConns != 3 {
		t.Fatalf("ingest MaxConns = %d, want 3", ingestCfg.MaxConns)
	}
	if _, ok := ingestCfg.ConnConfig.RuntimeParams["statement_timeout"]; ok {
		t.Fatal("ingest pool inherited statement_timeout")
	}
}

func TestBuildPoolConfigsZeroDisablesStatementTimeout(t *testing.T) {
	mainCfg, ingestCfg, err := buildPoolConfigs(
		"postgres://user:pass@localhost/db?statement_timeout=9s",
		Options{},
	)
	if err != nil {
		t.Fatalf("buildPoolConfigs: %v", err)
	}
	for name, cfg := range map[string]map[string]string{
		"main":   mainCfg.ConnConfig.RuntimeParams,
		"ingest": ingestCfg.ConnConfig.RuntimeParams,
	} {
		if _, ok := cfg["statement_timeout"]; ok {
			t.Fatalf("%s pool retained statement_timeout", name)
		}
	}
}

func TestBuildPoolConfigsOverridesAndClampsMinimum(t *testing.T) {
	mainCfg, _, err := buildPoolConfigs("postgres://user:pass@localhost/db", Options{MaxConns: 1})
	if err != nil {
		t.Fatalf("buildPoolConfigs: %v", err)
	}
	if mainCfg.MaxConns != 1 || mainCfg.MinConns != 1 {
		t.Fatalf("main pool bounds = min %d max %d, want 1/1", mainCfg.MinConns, mainCfg.MaxConns)
	}
}

func TestNilDBClose(t *testing.T) {
	var db *DB
	db.Close()
}
