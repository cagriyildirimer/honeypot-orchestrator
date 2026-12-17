package database

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	// retentionLockKey makes sure only one node purges at a time. ASCII "HPRetent".
	retentionLockKey int64 = 0x4850526574656E74

	DefaultRetentionInterval  = time.Hour
	DefaultRetentionBatchSize = 5000
	// retentionPause gives ingest and autovacuum room between batches.
	retentionPause = 200 * time.Millisecond
	// retentionFirstRunDelay keeps the purge away from the startup burst.
	retentionFirstRunDelay = 2 * time.Minute
)

// PurgeEventsBatch deletes at most limit events older than cutoff and returns
// how many rows went. It returns (0, nil) without deleting when another node
// holds the retention lock.
func (db *DB) PurgeEventsBatch(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if limit <= 0 {
		return 0, fmt.Errorf("retention batch limit must be positive: %d", limit)
	}
	var deleted int64
	err := pgx.BeginFunc(ctx, db.Pool, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", retentionLockKey).Scan(&locked); err != nil {
			return err
		}
		if !locked {
			return nil
		}
		// The subquery walks idx_events_timestamp from the oldest end, so each
		// batch is an index range scan, not a sequential scan.
		tag, err := tx.Exec(ctx, `
			DELETE FROM events
			WHERE id IN (
				SELECT id FROM events
				WHERE timestamp < $1
				ORDER BY timestamp
				LIMIT $2
			)`, cutoff, limit)
		if err != nil {
			return err
		}
		deleted = tag.RowsAffected()
		// Recordings are few and large; they age out with their events.
		_, err = tx.Exec(ctx, `
			DELETE FROM tty_recordings
			WHERE id IN (SELECT id FROM tty_recordings WHERE started_at < $1 ORDER BY started_at LIMIT $2)`,
			cutoff, limit)
		return err
	})
	return deleted, err
}

// batchPurger deletes up to limit rows older than cutoff.
type batchPurger func(ctx context.Context, cutoff time.Time, limit int) (int64, error)

// purgeOldEvents runs purge in batches until a batch comes back short, ctx is
// cancelled or an error occurs. It returns the total number of deleted rows.
func purgeOldEvents(ctx context.Context, purge batchPurger, cutoff time.Time, batchSize int, pause time.Duration) (int64, error) {
	if batchSize <= 0 {
		return 0, fmt.Errorf("retention batch size must be positive: %d", batchSize)
	}
	var total int64
	for {
		n, err := purge(ctx, cutoff, batchSize)
		total += n
		if err != nil {
			return total, err
		}
		if n < int64(batchSize) {
			return total, nil
		}
		if pause > 0 {
			timer := time.NewTimer(pause)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return total, ctx.Err()
			case <-timer.C:
			}
		}
	}
}

// StartRetention deletes events older than days every interval until ctx is
// cancelled. days <= 0 disables retention. The returned channel is closed
// when the loop has exited.
func (db *DB) StartRetention(ctx context.Context, days int, interval time.Duration) <-chan struct{} {
	return startRetentionLoop(ctx, db.PurgeEventsBatch, days, interval, retentionFirstRunDelay, DefaultRetentionBatchSize, retentionPause, time.Now)
}

func startRetentionLoop(ctx context.Context, purge batchPurger, days int, interval, firstDelay time.Duration, batchSize int, pause time.Duration, now func() time.Time) <-chan struct{} {
	done := make(chan struct{})
	if days <= 0 {
		log.Println("[DB] Event retention disabled (HONEYPOT_EVENT_RETENTION_DAYS=0).")
		close(done)
		return done
	}
	if interval <= 0 {
		interval = DefaultRetentionInterval
	}
	keep := time.Duration(days) * 24 * time.Hour
	log.Printf("[DB] Event retention: deleting events older than %d days every %s.\n", days, interval)

	go func() {
		defer close(done)
		timer := time.NewTimer(firstDelay)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			cutoff := now().Add(-keep)
			started := time.Now()
			n, err := purgeOldEvents(ctx, purge, cutoff, batchSize, pause)
			if err != nil && ctx.Err() == nil {
				log.Printf("[DB] Event retention pass failed after deleting %d events: %v\n", n, err)
			} else if n > 0 {
				log.Printf("[DB] Event retention deleted %d events older than %s in %s.\n", n, cutoff.Format(time.RFC3339), time.Since(started).Round(time.Millisecond))
			}
			timer.Reset(interval)
		}
	}()
	return done
}
