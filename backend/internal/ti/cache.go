package ti

import (
	"encoding/json"
	"os"
	"time"

	"honeypot-orchestrator/backend/internal/config"
)

const (
	// cacheTTL is how long a complete enrichment result is trusted.
	cacheTTL = 24 * time.Hour
	// retryTTL is how soon a result with a missing piece is retried: a
	// provider that failed, or one whose API key was added after caching.
	retryTTL = time.Hour
)

// Keys returns the AbuseIPDB and GreyNoise keys; environment variables win
// over config.yaml.
func Keys(cfg *config.AppConfig) (abuseKey, greyKey string) {
	abuseKey = cfg.ThreatIntel.AbuseIPDBKey
	greyKey = cfg.ThreatIntel.GreyNoiseKey
	if v := os.Getenv("HONEYPOT_TI_ABUSEIPDB_KEY"); v != "" {
		abuseKey = v
	}
	if v := os.Getenv("HONEYPOT_TI_GREYNOISE_KEY"); v != "" {
		greyKey = v
	}
	return abuseKey, greyKey
}

// NeedsRefresh decides whether a cached enrichment must be fetched again.
func NeedsRefresh(rawJSON string, updatedAt, now time.Time, haveAbuseKey, haveGreyKey bool) bool {
	age := now.Sub(updatedAt)
	if age >= cacheTTL {
		return true
	}
	var entry map[string]interface{}
	if err := json.Unmarshal([]byte(rawJSON), &entry); err != nil {
		return true
	}
	// Entries written before abuse_checked existed may hold fabricated
	// scores (hash-based AbuseIPDB fallback, GreyNoise "malicious" default).
	abuseChecked, hasField := entry["abuse_checked"].(bool)
	if !hasField {
		return true
	}
	if age < retryTTL {
		return false
	}
	greyChecked, _ := entry["greynoise_checked"].(bool)
	if haveAbuseKey && !abuseChecked {
		return true
	}
	if haveGreyKey && !greyChecked {
		return true
	}
	if c, _ := entry["country"].(string); c == "" || c == "Unknown" {
		return true
	}
	return false
}
