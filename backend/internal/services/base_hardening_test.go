package services

import (
	"sync"
	"testing"
	"time"

	"honeypot-orchestrator/backend/internal/profiles"
)

func TestProfileHolderConcurrentLoadStore(t *testing.T) {
	var h ProfileHolder
	linux := profiles.GetProfile("linux_server")
	windows := profiles.GetProfile("windows_server")
	h.Store(linux)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				if i%2 == 0 {
					h.Store(windows)
				} else if h.Load() == nil {
					t.Error("Load returned nil")
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestUDPRateLimiterBoundsSources(t *testing.T) {
	r := newUDPRateLimiter(1, 1, 2)
	now := time.Now()
	if !r.allow("192.0.2.1", now) || !r.allow("192.0.2.2", now) {
		t.Fatal("initial sources were unexpectedly rejected")
	}
	if r.allow("192.0.2.3", now) {
		t.Fatal("source table exceeded its bound")
	}
	if r.allow("192.0.2.1", now) {
		t.Fatal("per-source burst was not enforced")
	}
}
