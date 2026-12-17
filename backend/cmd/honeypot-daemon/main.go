package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"honeypot-orchestrator/backend/internal/config"
	"honeypot-orchestrator/backend/internal/database"
	"honeypot-orchestrator/backend/internal/defense"
	"honeypot-orchestrator/backend/internal/firewall"
	"honeypot-orchestrator/backend/internal/logger"
	"honeypot-orchestrator/backend/internal/sandbox"
	"honeypot-orchestrator/backend/internal/services"
	_ "honeypot-orchestrator/backend/internal/services/tcp"
	_ "honeypot-orchestrator/backend/internal/services/udp"
	"honeypot-orchestrator/backend/internal/siem"
	"honeypot-orchestrator/backend/internal/system"
	"honeypot-orchestrator/backend/internal/ti"
	"honeypot-orchestrator/backend/internal/web"
)

func main() {
	configPath := flag.String("config", "config.yaml", "Path to config.yaml file")
	flag.Parse()

	// The sandbox broker is a separate role: it holds the Docker socket,
	// faces no attacker and needs neither the config file nor the database.
	if os.Getenv("HONEYPOT_ROLE") == "sandbox-broker" {
		runSandboxBroker()
		return
	}

	log.Println("Starting Go Honeypot Daemon (Faz 1)...")

	appCfg, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v\n", err)
	}

	role := os.Getenv("HONEYPOT_ROLE")
	// With an external firewall (the decoy pod's guard), the decoys keep no
	// NET_ADMIN at all: a compromised decoy cannot touch the rules.
	externalFW := os.Getenv("HONEYPOT_FIREWALL") == "external"
	caps := system.DecoyCapabilities
	switch {
	case role == "firewall":
		caps = system.FirewallCapabilities
	case externalFW:
		caps = system.BindOnlyCapabilities
	}

	// Decoy and firewall nodes start as root only to own their volumes, then
	// drop to an unprivileged user keeping just the capabilities they need.
	if spec := os.Getenv("HONEYPOT_RUN_AS"); spec != "" {
		uid, gid, err := system.ParseUser(spec)
		if err != nil {
			log.Fatalf("HONEYPOT_RUN_AS: %v\n", err)
		}
		if os.Getenv("XTABLES_LOCKFILE") == "" {
			_ = os.Setenv("XTABLES_LOCKFILE", "/tmp/xtables.lock")
		}
		if os.Geteuid() == 0 {
			system.ChownTree(uid, gid, filepath.Dir(appCfg.Logging.Path), os.Getenv("HONEYPOT_STATE_DIR"))
		}
		if err := system.DropPrivileges(uid, gid, caps); err != nil {
			log.Fatalf("Dropping privileges failed: %v\n", err)
		}
		log.Printf("Running as uid %d gid %d (kept %s).\n", os.Getuid(), os.Getgid(), system.CapNames(caps))
	}
	log.Printf("Configuration loaded successfully. Active profile: %s\n", appCfg.Profile)

	db, err := connectDB(appCfg)
	if err != nil {
		log.Fatalf("Database connection failed: %v\n", err)
	}
	defer db.Close()
	log.Println("Database connection established.")

	if role == "firewall" {
		runFirewall(appCfg, db)
		return
	}

	// Only the panel node manages users; decoy nodes cannot even read them.
	if appCfg.Web.Enabled {
		if _, err := db.GetUser(context.Background(), appCfg.Auth.Username); err != nil {
			hashed, err := web.HashPassword(appCfg.Auth.Password)
			if err == nil {
				_ = db.SaveUser(context.Background(), appCfg.Auth.Username, hashed, "admin")
				log.Printf("Default admin user '%s' pre-created in database.\n", appCfg.Auth.Username)
			}
		}
	}

	defenseSys := defense.NewDefenseSystem(db)
	defenseSys.SetPurgeExpired(appCfg.DB.Migrate)
	siemForwarder := siem.NewForwarder(db)
	siemForwarder.Sync(context.Background())

	eventLogger := logger.NewEventLogger(db, 1000, siemForwarder)
	defer eventLogger.Close()

	// Breadcrumb passwords derive from a seed kept in the database, so bait
	// planted in the decoys keeps matching across restarts and nodes.
	seed, err := db.EnsureSystemSetting(context.Background(), "breadcrumb_seed", services.NewBreadcrumbSeed())
	if err != nil {
		log.Fatalf("Failed to load breadcrumb seed: %v\n", err)
	}
	services.SetCredentials(services.PolicyFromEnv(seed))

	// Initialize and start central Orchestrator
	orch := services.NewOrchestrator(db, appCfg, eventLogger, defenseSys)
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()

	// Every node keeps an in-memory copy of the black/whitelist, but only the
	// node that hosts the decoys enforces bans in iptables: in LAN mode the
	// web container lives in a different network namespace than the decoys.
	var fwSync defense.FirewallSyncer
	if os.Getenv("HONEYPOT_DECOYS_ENABLED") != "false" && !externalFW {
		fwSync = system.SyncBlacklistFirewall
	}
	defenseSys.StartSync(runCtx, fwSync)

	if err := orch.Start(runCtx); err != nil {
		log.Fatalf("Failed to start Honeypot Orchestrator: %v\n", err)
	}
	defer orch.Stop()

	if appCfg.Web.Enabled {
		srv := web.NewServer(db, appCfg, eventLogger, defenseSys, orch, siemForwarder)
		go func() {
			if err := srv.StartServer(runCtx); err != nil {
				log.Printf("Web API Server error: %v\n", err)
			}
		}()
	}

	if os.Getenv("HONEYPOT_TI_WORKER_ENABLED") == "true" {
		ti.StartWorker(runCtx, db, appCfg)
	}

	eventLogger.Log(map[string]interface{}{
		"service":    "orchestrator",
		"event_type": "started",
		"summary":    "Go Honeypot Daemon started.",
	})

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	sig := <-sigCh
	log.Printf("Received signal %v. Gracefully shutting down...\n", sig)

	eventLogger.Log(map[string]interface{}{
		"service":    "orchestrator",
		"event_type": "stopping",
		"summary":    "Go Honeypot Daemon stopping.",
	})

	log.Println("Honeypot shutdown complete.")
}

// connectDB opens the database with the configured options. A node that
// does not migrate (the decoys) waits for the panel node to create the
// schema and its role, instead of failing on first boot.
func connectDB(appCfg *config.AppConfig) (*database.DB, error) {
	opts := database.DefaultOptions()
	if appCfg.DB.MaxConns > 0 {
		opts.MaxConns = int32(appCfg.DB.MaxConns)
	}
	if appCfg.DB.IngestMaxConns > 0 {
		opts.IngestMaxConns = int32(appCfg.DB.IngestMaxConns)
	}
	opts.StatementTimeout = appCfg.DB.StatementTimeout
	opts.SkipBigintMigration = appCfg.DB.SkipBigintMigration
	opts.NoMigrate = !appCfg.DB.Migrate
	if appCfg.DB.Migrate {
		opts.DecoyRolePassword = appCfg.DB.DecoyRolePassword
	}

	deadline := time.Now().Add(10 * time.Second)
	if opts.NoMigrate {
		deadline = time.Now().Add(5 * time.Minute)
	}
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		db, err := database.ConnectWithOptions(ctx, appCfg.DBURL, opts)
		cancel()
		if err == nil || time.Now().After(deadline) {
			return db, err
		}
		log.Printf("Database not ready, retrying: %v\n", err)
		time.Sleep(3 * time.Second)
	}
}

func runSandboxBroker() {
	log.Println("Starting sandbox broker...")
	b, err := sandbox.NewBroker(sandbox.BrokerConfigFromEnv())
	if err != nil {
		log.Fatalf("Sandbox broker: %v\n", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := b.Run(ctx); err != nil {
		log.Fatalf("Sandbox broker: %v\n", err)
	}
}

// runFirewall is the decoy pod's network guard (see internal/firewall).
func runFirewall(appCfg *config.AppConfig, db *database.DB) {
	cfg, err := firewall.ConfigFromEnv()
	if err != nil {
		log.Fatalf("Firewall: %v\n", err)
	}
	events := logger.NewEventLogger(db, 200, nil)
	defer events.Close()
	ds := defense.NewDefenseSystem(db)
	ds.SetPurgeExpired(false)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := firewall.NewGuard(cfg, appCfg, db, events).Run(ctx, ds); err != nil {
		log.Fatalf("Firewall: %v\n", err)
	}
}
