package tcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"honeypot-orchestrator/backend/internal/services"
)

const (
	payloadCaptureDir   = "/app/logs/captured_malware"
	payloadMaxBytes     = 5 * 1024 * 1024
	payloadFetchTimeout = 10 * time.Second
	payloadMaxRedirects = 3
)

// fakeDownloadedScript is what the attacker sees when reading a "downloaded" file.
// Real fetched bytes are never echoed back, otherwise the decoy becomes a read-SSRF proxy.
var fakeDownloadedScript = []byte("#!/bin/sh\n")

var errBlockedDestination = errors.New("destination address is not publicly routable")

// nonPublicPrefixes covers ranges not caught by netip.Addr helper methods.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("64:ff9b::/96"),
}

// isPublicAddr reports whether addr is a globally routable unicast address.
func isPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() ||
		addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// guardedDialControl runs after DNS resolution for every connection attempt
// (including redirects), so DNS rebinding cannot reach internal hosts.
func guardedDialControl(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !isPublicAddr(addr) {
		return errBlockedDestination
	}
	return nil
}

var payloadHTTPClient = &http.Client{
	Timeout: payloadFetchTimeout,
	Transport: &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout: 5 * time.Second,
			Control: guardedDialControl,
		}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= payloadMaxRedirects {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return errors.New("redirect to unsupported scheme")
		}
		return nil
	},
}

func payloadFetchEnabled() bool {
	return !strings.EqualFold(os.Getenv("HONEYPOT_PAYLOAD_FETCH"), "false")
}

// fetchPayload downloads rawURL with SSRF protections. It returns the bytes
// (possibly empty) and a human-readable status for logging.
func fetchPayload(ctx context.Context, rawURL string) ([]byte, string) {
	if !payloadFetchEnabled() {
		return nil, "fetch_disabled"
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, "unsupported_url"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "invalid_request"
	}
	req.Header.Set("User-Agent", "Wget/1.21.2")

	resp, err := payloadHTTPClient.Do(req)
	if err != nil {
		if errors.Is(err, errBlockedDestination) {
			return nil, "blocked_destination"
		}
		return nil, "fetch_failed"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Sprintf("http_%d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, payloadMaxBytes+1))
	if err != nil {
		return nil, "read_failed"
	}
	if len(data) > payloadMaxBytes {
		return data[:payloadMaxBytes], "truncated"
	}
	return data, "ok"
}

// sanitizeFilename reduces an attacker-supplied name to a safe single path component.
func sanitizeFilename(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if len(out) > 100 {
		out = out[:100]
	}
	if out == "" {
		out = "download.bin"
	}
	return out
}

// storeCapturedPayload writes the payload to disk and returns its path.
// Identical payloads are stored once, and the directory is kept under the
// quota by deleting the oldest captures first.
func storeCapturedPayload(srcIP, filename string, data []byte) string {
	return storeCapturedPayloadIn(payloadCaptureDir, payloadQuotaBytes(), srcIP, filename, data)
}

func storeCapturedPayloadIn(dir string, quota int64, srcIP, filename string, data []byte) string {
	if len(data) == 0 {
		return ""
	}
	storeMu.Lock()
	defer storeMu.Unlock()
	if err := os.MkdirAll(dir, 0750); err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	tag := hex.EncodeToString(sum[:8])
	if p := existingCopy(dir, tag); p != "" {
		return p
	}
	if !makeRoom(dir, int64(len(data)), quota) {
		return ""
	}
	name := fmt.Sprintf("%s_%s_%s_%s",
		time.Now().UTC().Format("20060102_150405"),
		sanitizeFilename(srcIP),
		tag,
		sanitizeFilename(filename))
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0640); err != nil {
		return ""
	}
	return path
}

// captureDownload fetches rawURL with the SSRF guards, stores and analyses
// the payload, logs captured_payload or download_attempt, and returns the
// number of bytes fetched (0 when nothing was fetched).
func captureDownload(rawURL, filename, srcIP string, baseFields map[string]interface{}, logEvent func(eventType string, fields map[string]interface{})) int {
	var data []byte
	status := "rate_limited"
	if payloadFetchAllowed(srcIP) {
		ctx, cancel := context.WithTimeout(context.Background(), payloadFetchTimeout)
		data, status = fetchPayload(ctx, rawURL)
		cancel()
	}

	storedPath := storeCapturedPayload(srcIP, filename, data)

	fields := map[string]interface{}{}
	for k, v := range baseFields {
		fields[k] = v
	}
	fields["filename"] = filename
	fields["download_url"] = rawURL
	fields["fetch_status"] = status
	fields["file_size"] = len(data)

	if len(data) > 0 {
		sum := sha256.Sum256(data)
		malwareType, scanDetails := services.AnalyzePayload(filename, data)
		fields["sha256"] = hex.EncodeToString(sum[:])
		fields["malware_type"] = malwareType
		fields["details"] = scanDetails
		fields["stored_path"] = storedPath
		fields["summary"] = fmt.Sprintf("Malware payload '%s' captured from %s. Type: %s", filename, srcIP, malwareType)
		logEvent("captured_payload", fields)
	} else {
		fields["summary"] = fmt.Sprintf("Download attempt of '%s' from %s (%s)", rawURL, srcIP, status)
		logEvent("download_attempt", fields)
	}
	return len(data)
}
