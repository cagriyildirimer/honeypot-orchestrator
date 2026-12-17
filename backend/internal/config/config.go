package config

import (
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type ServiceConfig struct {
	Enabled bool   `yaml:"enabled"`
	Host    string `yaml:"host"`
	Port    int    `yaml:"port"`
}

type LoggingConfig struct {
	Path string `yaml:"path"`
}

type WebConfig struct {
	Enabled bool   `yaml:"enabled"`
	Host    string `yaml:"host"`
	Port    int    `yaml:"port"`
}

type AuthConfig struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

type ThreatIntelConfig struct {
	AbuseIPDBKey string `yaml:"abuseipdb_key"`
	GreyNoiseKey string `yaml:"greynoise_key"`
}

type RawYamlConfig struct {
	Host        string                   `yaml:"host"`
	Profile     string                   `yaml:"profile"`
	Logging     LoggingConfig            `yaml:"logging"`
	Web         WebConfig                `yaml:"web"`
	Auth        AuthConfig               `yaml:"auth"`
	ThreatIntel ThreatIntelConfig        `yaml:"threat_intel"`
	Services    map[string]ServiceConfig `yaml:"services"`
}

// DBConfig holds connection pool and maintenance settings.
type DBConfig struct {
	// MaxConns is the size of the shared (API/analytics) pool. 0 keeps the
	// pool_max_conns value of the URL or the database package default.
	MaxConns int
	// IngestMaxConns is the size of the dedicated event-ingest pool.
	IngestMaxConns int
	// StatementTimeout bounds every statement on the shared pool (0 = off).
	StatementTimeout time.Duration
	// EventRetentionDays deletes events older than this many days (0 = off).
	EventRetentionDays int
	// SkipBigintMigration defers the events.id INT -> BIGINT rewrite (for
	// very large tables that need a maintenance window).
	SkipBigintMigration bool
	// Migrate is false on least-privilege nodes (decoys), which must not
	// run DDL (HONEYPOT_DB_MIGRATE=false).
	Migrate bool
	// DecoyRolePassword (HONEYPOT_DECOY_DB_PASSWORD) makes a migrating node
	// create/update the insert-only decoy role.
	DecoyRolePassword string
}

type SIEMConfig struct {
	// QueueSize is the per-target bounded queue length.
	QueueSize int
}

type AppConfig struct {
	Host        string
	Profile     string
	DBURL       string
	DB          DBConfig
	SIEM        SIEMConfig
	Logging     LoggingConfig
	Web         WebConfig
	Auth        AuthConfig
	ThreatIntel ThreatIntelConfig
	Services    map[string]ServiceConfig
	// SecretKey (HONEYPOT_SECRET_KEY) keys the CSRF HMAC. Empty means a
	// random per-process key is used.
	SecretKey string
}

// Defaults for the settings above.
const (
	DefaultDBMaxConns           = 20
	DefaultDBIngestMaxConns     = 4
	DefaultDBStatementTimeout   = 15 * time.Second
	DefaultEventRetentionDays   = 90
	DefaultSIEMQueueSize        = 10000
	MinAdminPasswordLength      = 12
	defaultAdminUsername        = "admin"
	maxDBConnsSanityLimit       = 500
	maxRetentionDaysSanityLimit = 36500
)

// knownWeakPasswords are published defaults and common choices that must
// never protect the panel, whatever their length.
var knownWeakPasswords = map[string]struct{}{
	"admin123": {}, "admin": {}, "password": {}, "changeme": {}, "change_me": {},
	"honeypot": {}, "123456": {}, "12345678": {}, "123456789012": {},
	"password123": {}, "password1234": {}, "admin1234567": {}, "admin12345678": {},
	"changeme1234": {}, "honeypot1234": {}, "honeypot123": {}, "qwertyuiop12": {},
	"administrator": {}, "honeypot_password": {},
}

// IsWeakPassword reports whether p is too short or a well-known default.
func IsWeakPassword(p string) bool {
	if len(p) < MinAdminPasswordLength {
		return true
	}
	_, weak := knownWeakPasswords[strings.ToLower(strings.TrimSpace(p))]
	return weak
}

func getEnvStr(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}
	b, err := strconv.ParseBool(val)
	if err != nil {
		return fallback
	}
	return b
}

func getEnvInt(key string, fallback int) int {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}
	i, err := strconv.Atoi(val)
	if err != nil {
		return fallback
	}
	return i
}

func getEnvDuration(key string, fallback time.Duration) time.Duration {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	if d, err := time.ParseDuration(val); err == nil && d >= 0 {
		return d
	}
	// Plain integers are seconds.
	if i, err := strconv.ParseInt(val, 10, 64); err == nil && i >= 0 && i <= int64(time.Duration(1<<63-1)/time.Second) {
		return time.Duration(i) * time.Second
	}
	return fallback
}

// getEnvIntRange returns the env value if it parses and lies in [min, max],
// otherwise fallback.
func getEnvIntRange(key string, fallback, min, max int) int {
	i := getEnvInt(key, fallback)
	if i < min || i > max {
		return fallback
	}
	return i
}

func serviceEnvKey(serviceName, field string) string {
	upperService := strings.ToUpper(serviceName)
	return "HONEYPOT_SERVICE_" + upperService + "_" + field
}

func LoadConfig(configPath string) (*AppConfig, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}

	var raw RawYamlConfig
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	baseHost := getEnvStr("HONEYPOT_HOST", raw.Host)
	if baseHost == "" {
		baseHost = "127.0.0.1"
	}

	profile := getEnvStr("HONEYPOT_PROFILE", raw.Profile)
	if profile == "" {
		profile = "windows_server"
	}

	dbURL := getEnvStr("HONEYPOT_DB_URL", "postgresql://honeypot:honeypot_password@localhost:5432/honeypot")
	dbURL = strings.Replace(dbURL, "postgresql+asyncpg://", "postgresql://", 1)
	dbURL = strings.Replace(dbURL, "postgres+asyncpg://", "postgresql://", 1)

	logPath := getEnvStr("HONEYPOT_LOG_PATH", raw.Logging.Path)
	if logPath == "" {
		logPath = "logs/events.jsonl"
	}

	webEnabled := getEnvBool("HONEYPOT_WEB_ENABLED", raw.Web.Enabled)
	webHost := getEnvStr("HONEYPOT_WEB_HOST", raw.Web.Host)
	if webHost == "" {
		webHost = baseHost
	}
	webPort := getEnvInt("HONEYPOT_WEB_PORT", raw.Web.Port)
	if webPort == 0 {
		webPort = 8000
	}

	authUsername := getEnvStr("HONEYPOT_AUTH_USERNAME", raw.Auth.Username)
	if authUsername == "" {
		authUsername = defaultAdminUsername
	}
	// No built-in default password: an empty value makes the daemon generate
	// a random one for the bootstrap admin (see web.BootstrapAdmin).
	authPassword := getEnvStr("HONEYPOT_AUTH_PASSWORD", raw.Auth.Password)

	dbCfg := DBConfig{
		MaxConns:            getEnvIntRange("HONEYPOT_DB_MAX_CONNS", 0, 1, maxDBConnsSanityLimit),
		IngestMaxConns:      getEnvIntRange("HONEYPOT_DB_INGEST_MAX_CONNS", DefaultDBIngestMaxConns, 1, maxDBConnsSanityLimit),
		StatementTimeout:    getEnvDuration("HONEYPOT_DB_STATEMENT_TIMEOUT", DefaultDBStatementTimeout),
		EventRetentionDays:  getEnvIntRange("HONEYPOT_EVENT_RETENTION_DAYS", DefaultEventRetentionDays, 0, maxRetentionDaysSanityLimit),
		SkipBigintMigration: getEnvBool("HONEYPOT_DB_SKIP_BIGINT_MIGRATION", false),
		Migrate:             getEnvBool("HONEYPOT_DB_MIGRATE", true),
		DecoyRolePassword:   os.Getenv("HONEYPOT_DECOY_DB_PASSWORD"),
	}
	siemCfg := SIEMConfig{
		QueueSize: getEnvIntRange("HONEYPOT_SIEM_QUEUE_SIZE", DefaultSIEMQueueSize, 1, 1000000),
	}

	abuseKey := getEnvStr("HONEYPOT_TI_ABUSEIPDB_KEY", raw.ThreatIntel.AbuseIPDBKey)
	greyKey := getEnvStr("HONEYPOT_TI_GREYNOISE_KEY", raw.ThreatIntel.GreyNoiseKey)

	services := make(map[string]ServiceConfig)
	for name, val := range raw.Services {
		// Environment before file, specific before general: a per-service
		// host in config.yaml must not silently override HONEYPOT_HOST.
		svcHost := os.Getenv(serviceEnvKey(name, "HOST"))
		if svcHost == "" {
			svcHost = os.Getenv("HONEYPOT_HOST")
		}
		if svcHost == "" {
			svcHost = val.Host
		}
		if svcHost == "" {
			svcHost = baseHost
		}
		services[name] = ServiceConfig{
			Enabled: getEnvBool(serviceEnvKey(name, "ENABLED"), val.Enabled),
			Host:    svcHost,
			Port:    getEnvInt(serviceEnvKey(name, "PORT"), val.Port),
		}
	}

	return &AppConfig{
		Host:      baseHost,
		Profile:   profile,
		DBURL:     dbURL,
		DB:        dbCfg,
		SIEM:      siemCfg,
		SecretKey: os.Getenv("HONEYPOT_SECRET_KEY"),
		Logging:   LoggingConfig{Path: logPath},
		Web: WebConfig{
			Enabled: webEnabled,
			Host:    webHost,
			Port:    webPort,
		},
		Auth: AuthConfig{
			Username: authUsername,
			Password: authPassword,
		},
		ThreatIntel: ThreatIntelConfig{
			AbuseIPDBKey: abuseKey,
			GreyNoiseKey: greyKey,
		},
		Services: services,
	}, nil
}
