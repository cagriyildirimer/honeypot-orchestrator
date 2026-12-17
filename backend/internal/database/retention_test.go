package database

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPurgeOldEventsBatchesUntilShort(t *testing.T) {
	results := []int64{5, 5, 2}
	calls := 0
	purge := func(context.Context, time.Time, int) (int64, error) {
		result := results[calls]
		calls++
		return result, nil
	}
	total, err := purgeOldEvents(context.Background(), purge, time.Now(), 5, 0)
	if err != nil {
		t.Fatalf("purgeOldEvents: %v", err)
	}
	if total != 12 || calls != 3 {
		t.Fatalf("total/calls = %d/%d, want 12/3", total, calls)
	}
}

func TestPurgeOldEventsCancellationDuringPause(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	purge := func(context.Context, time.Time, int) (int64, error) {
		cancel()
		return 5, nil
	}
	total, err := purgeOldEvents(ctx, purge, time.Now(), 5, time.Hour)
	if total != 5 || !errors.Is(err, context.Canceled) {
		t.Fatalf("total/error = %d/%v, want 5/context.Canceled", total, err)
	}
}

func TestPurgeOldEventsRejectsInvalidBatchSize(t *testing.T) {
	called := false
	purge := func(context.Context, time.Time, int) (int64, error) {
		called = true
		return 0, nil
	}
	if _, err := purgeOldEvents(context.Background(), purge, time.Now(), 0, 0); err == nil {
		t.Fatal("expected invalid batch size error")
	}
	if called {
		t.Fatal("purger called with invalid batch size")
	}
}

func TestRetentionLoopStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := startRetentionLoop(ctx, nil, 1, time.Hour, time.Hour, 1, 0, time.Now)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("retention loop did not stop")
	}
}
