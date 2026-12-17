package tcp

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits that keep the decoy from becoming a download engine or filling
// the disk: attackers decide how often we fetch and what they leave behind.

// rateWindow counts events in a sliding one-minute window.
type rateWindow struct {
	mu     sync.Mutex
	global []time.Time
	perIP  map[string][]time.Time
	now    func() time.Time
}

func newRateWindow() *rateWindow {
	return &rateWindow{perIP: map[string][]time.Time{}, now: time.Now}
}

func prune(ts []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(ts) && ts[i].Before(cutoff) {
		i++
	}
	return ts[i:]
}

// allow records an attempt for ip if both limits permit it.
func (r *rateWindow) allow(ip string, global, perIP int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	cutoff := now.Add(-time.Minute)
	r.global = prune(r.global, cutoff)
	r.perIP[ip] = prune(r.perIP[ip], cutoff)
	if len(r.perIP[ip]) == 0 {
		delete(r.perIP, ip)
	}
	if len(r.global) >= global || len(r.perIP[ip]) >= perIP {
		return false
	}
	r.global = append(r.global, now)
	r.perIP[ip] = append(r.perIP[ip], now)
	if len(r.perIP) > 10000 { // bounded memory under a flood of IPs
		for k := range r.perIP {
			delete(r.perIP, k)
			break
		}
	}
	return true
}

var fetchRate = newRateWindow()

func envPositive(key string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil && v > 0 {
		return v
	}
	return def
}

// payloadFetchAllowed applies HONEYPOT_PAYLOAD_RATE (per minute, all
// attackers, default 20) and HONEYPOT_PAYLOAD_RATE_PER_IP (default 5).
func payloadFetchAllowed(srcIP string) bool {
	return fetchRate.allow(srcIP, envPositive("HONEYPOT_PAYLOAD_RATE", 20), envPositive("HONEYPOT_PAYLOAD_RATE_PER_IP", 5))
}

var storeMu sync.Mutex

// payloadQuotaBytes is HONEYPOT_PAYLOAD_QUOTA_MB (default 512 MiB).
func payloadQuotaBytes() int64 {
	return int64(envPositive("HONEYPOT_PAYLOAD_QUOTA_MB", 512)) << 20
}

type storedFile struct {
	path  string
	size  int64
	mtime time.Time
}

func listStored(dir string) ([]storedFile, int64) {
	var files []storedFile
	var total int64
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
			files = append(files, storedFile{p, info.Size(), info.ModTime()})
			total += info.Size()
		}
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i].mtime.Before(files[j].mtime) })
	return files, total
}

// existingCopy returns a stored file with the same hash tag, if any: the
// same malware pushed by a thousand bots is kept once.
func existingCopy(dir, hashTag string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "_"+hashTag+"_") {
			return filepath.Join(dir, e.Name())
		}
	}
	return ""
}

// makeRoom deletes the oldest captures until need more bytes fit under the
// quota with 10% headroom. It reports false when need alone exceeds it.
func makeRoom(dir string, need, quota int64) bool {
	if need > quota {
		return false
	}
	files, total := listStored(dir)
	if total+need <= quota {
		return true
	}
	target := quota*9/10 - need
	if target < 0 {
		target = 0
	}
	for _, f := range files {
		if total <= target {
			break
		}
		if os.Remove(f.path) == nil {
			total -= f.size
		}
	}
	return total+need <= quota
}
