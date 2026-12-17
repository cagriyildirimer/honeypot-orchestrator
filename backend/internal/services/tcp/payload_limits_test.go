package tcp

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFetchRateWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	r := newRateWindow()
	r.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if !r.allow("198.51.100.1", 5, 3) {
			t.Fatalf("attempt %d refused", i)
		}
	}
	if r.allow("198.51.100.1", 5, 3) {
		t.Fatal("per-IP limit not enforced")
	}
	if !r.allow("198.51.100.2", 5, 3) || !r.allow("198.51.100.3", 5, 3) {
		t.Fatal("other IPs refused")
	}
	if r.allow("198.51.100.4", 5, 3) {
		t.Fatal("global limit not enforced")
	}
	now = now.Add(61 * time.Second)
	if !r.allow("198.51.100.1", 5, 3) {
		t.Fatal("window did not slide")
	}
}

func TestPayloadStoreDedupesAndKeepsQuota(t *testing.T) {
	dir := t.TempDir()
	a := bytes.Repeat([]byte("A"), 400)
	p1 := storeCapturedPayloadIn(dir, 1000, "1.2.3.4", "a.sh", a)
	p2 := storeCapturedPayloadIn(dir, 1000, "5.6.7.8", "other-name.sh", a)
	if p1 == "" || p1 != p2 {
		t.Fatalf("identical payload stored twice: %q %q", p1, p2)
	}
	// Age the first file so it is the one evicted.
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(p1, old, old)
	b := bytes.Repeat([]byte("B"), 400)
	c := bytes.Repeat([]byte("C"), 400)
	pb := storeCapturedPayloadIn(dir, 1000, "1.2.3.4", "b", b)
	pc := storeCapturedPayloadIn(dir, 1000, "1.2.3.4", "c", c)
	if pb == "" || pc == "" {
		t.Fatal("new payloads not stored")
	}
	if _, err := os.Stat(p1); !os.IsNotExist(err) {
		t.Fatal("oldest capture not evicted")
	}
	_, total := listStored(dir)
	if total > 1000 {
		t.Fatalf("quota exceeded: %d", total)
	}
	if p := storeCapturedPayloadIn(dir, 1000, "1.2.3.4", "huge", bytes.Repeat([]byte("H"), 2000)); p != "" {
		t.Fatal("payload larger than the quota stored")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*")); len(m) != 2 {
		t.Fatalf("unexpected files %v", m)
	}
}
