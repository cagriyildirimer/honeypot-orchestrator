package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadConfig(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.yaml")

	yamlContent := `
host: "127.0.0.1"
profile: "windows_server"
logging:
  path: "logs/events.jsonl"
web:
  enabled: true
  host: "127.0.0.1"
  port: 8000
auth:
  username: "admin"
  password: "testpassword"
threat_intel:
  abuseipdb_key: "test_abuse_key"
  greynoise_key: "test_grey_key"
services:
  http_windows:
    enabled: true
    host: "127.0.0.1"
    port: 80
`
	if err := os.WriteFile(configPath, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("Failed to create test config file: %v", err)
	}

	cfg, err := LoadConfig(configPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}

	if cfg.Host != "127.0.0.1" {
		t.Errorf("Expected Host '127.0.0.1', got '%s'", cfg.Host)
	}
	if cfg.Profile != "windows_server" {
		t.Errorf("Expected Profile 'windows_server', got '%s'", cfg.Profile)
	}
	if cfg.Auth.Username != "admin" {
		t.Errorf("Expected Auth.Username 'admin', got '%s'", cfg.Auth.Username)
	}
	if cfg.Auth.Password != "testpassword" {
		t.Errorf("Expected Auth.Password 'testpassword', got '%s'", cfg.Auth.Password)
	}
	if !cfg.Services["http_windows"].Enabled {
		t.Errorf("Expected http_windows service to be enabled")
	}
}

func TestGetEnvDuration(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{name: "duration", value: "250ms", want: 250 * time.Millisecond},
		{name: "integer seconds", value: "12", want: 12 * time.Second},
		{name: "negative", value: "-1s", want: time.Minute},
		{name: "overflow", value: "9223372036854775807", want: time.Minute},
		{name: "invalid", value: "later", want: time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TEST_DURATION", tt.value)
			if got := getEnvDuration("TEST_DURATION", time.Minute); got != tt.want {
				t.Fatalf("getEnvDuration() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestIsWeakPassword(t *testing.T) {
	for _, password := range []string{"short", " Administrator ", "password1234"} {
		if !IsWeakPassword(password) {
			t.Errorf("IsWeakPassword(%q) = false", password)
		}
	}
	if IsWeakPassword("correct-horse-battery-staple") {
		t.Fatal("strong password classified as weak")
	}
}

func TestServiceHostPrecedence(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	yamlContent := `
host: "127.0.0.1"
services:
  ssh_linux:
    enabled: true
    host: "0.0.0.0"
    port: 2222
  ftp_linux:
    enabled: true
    port: 2121
`
	if err := os.WriteFile(configPath, []byte(yamlContent), 0644); err != nil {
		t.Fatal(err)
	}
	load := func() *AppConfig {
		t.Helper()
		cfg, err := LoadConfig(configPath)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	// No environment: the file decides.
	if cfg := load(); cfg.Services["ssh_linux"].Host != "0.0.0.0" || cfg.Services["ftp_linux"].Host != "127.0.0.1" {
		t.Fatalf("file only: %+v", cfg.Services)
	}
	// HONEYPOT_HOST wins over a per-service host in the file.
	t.Setenv("HONEYPOT_HOST", "10.0.0.5")
	if cfg := load(); cfg.Services["ssh_linux"].Host != "10.0.0.5" || cfg.Services["ftp_linux"].Host != "10.0.0.5" {
		t.Fatalf("HONEYPOT_HOST: %+v", cfg.Services)
	}
	// The per-service variable wins over everything.
	t.Setenv("HONEYPOT_SERVICE_SSH_LINUX_HOST", "127.0.0.1")
	if cfg := load(); cfg.Services["ssh_linux"].Host != "127.0.0.1" || cfg.Services["ftp_linux"].Host != "10.0.0.5" {
		t.Fatalf("service env: %+v", cfg.Services)
	}
}
