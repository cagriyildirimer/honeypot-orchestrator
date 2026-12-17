package logger

import (
	"context"
	"encoding/json"
	"log"
	"sync"
	"time"

	"honeypot-orchestrator/backend/internal/database"
)

type SiemForwarder interface {
	Forward(evt *database.Event)
}

type EventLogger struct {
	db        *database.DB
	queue     chan *database.Event
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	forwarder SiemForwarder
	// recordings receives TTY recordings of a capture logger (tests).
	recordings chan *database.TTYRecording
}

func NewEventLogger(db *database.DB, queueSize int, sf SiemForwarder) *EventLogger {
	ctx, cancel := context.WithCancel(context.Background())
	el := &EventLogger{
		db:        db,
		queue:     make(chan *database.Event, queueSize),
		ctx:       ctx,
		cancel:    cancel,
		forwarder: sf,
	}
	el.wg.Add(1)
	go el.run()
	return el
}

func (el *EventLogger) Log(evt map[string]interface{}) {
	service, _ := evt["service"].(string)
	eventType, _ := evt["event_type"].(string)
	service = sanitizeText(service)
	eventType = sanitizeText(eventType)

	var srcIP *string
	if val, ok := evt["src_ip"].(string); ok && val != "" {
		val = sanitizeText(val)
		srcIP = &val
	}

	var srcPort *int
	if val, ok := evt["src_port"].(int); ok {
		srcPort = &val
	} else if valFloat, ok := evt["src_port"].(float64); ok {
		iVal := int(valFloat)
		srcPort = &iVal
	}

	var summary *string
	if val, ok := evt["summary"].(string); ok && val != "" {
		val = sanitizeText(val)
		summary = &val
	}

	var sessionID *string
	if val, ok := evt["session_id"].(string); ok && validSessionID(val) {
		sessionID = &val
	}

	detailsMap := make(map[string]interface{})
	for k, v := range evt {
		if k != "service" && k != "event_type" && k != "src_ip" && k != "src_port" && k != "summary" && k != "timestamp" && k != "session_id" {
			detailsMap[sanitizeText(k)] = sanitizeValue(v)
		}
	}

	var details json.RawMessage
	if len(detailsMap) > 0 {
		if data, err := json.Marshal(detailsMap); err == nil {
			details = data
		}
	}

	dbEvt := &database.Event{
		Timestamp: time.Now().UTC(),
		Service:   service,
		EventType: eventType,
		SrcIP:     srcIP,
		SrcPort:   srcPort,
		Summary:   summary,
		Details:   details,
		SessionID: sessionID,
	}

	// Also print to stdout matching python log statement
	ipStr := "N/A"
	if srcIP != nil {
		ipStr = *srcIP
	}
	sumStr := ""
	if summary != nil {
		sumStr = *summary
	}
	// %q escapes control characters so attacker data cannot inject terminal escape sequences.
	log.Printf("[EVENT] service=%q event_type=%q src_ip=%q summary=%q\n", service, eventType, ipStr, sumStr)

	select {
	case el.queue <- dbEvt:
	default:
		log.Println("Event logger queue full, dropping event:", service, eventType)
	}
}

func (el *EventLogger) run() {
	defer el.wg.Done()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	var batch []*database.Event
	maxBatchSize := 100

	flush := func() {
		if len(batch) == 0 {
			return
		}
		el.writeBatch(batch)
		batch = batch[:0]
	}

	for {
		select {
		case evt := <-el.queue:
			batch = append(batch, evt)
			if el.forwarder != nil {
				el.forwarder.Forward(evt)
			}
			if len(batch) >= maxBatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-el.ctx.Done():
			// Drain remaining events from queue before final flush
			for {
				select {
				case evt := <-el.queue:
					batch = append(batch, evt)
					if el.forwarder != nil {
						el.forwarder.Forward(evt)
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

// eventInserter is the subset of the database used by the logger (allows testing).
type eventInserter interface {
	InsertEventsBatch(ctx context.Context, events []*database.Event) error
	InsertEvent(ctx context.Context, evt *database.Event) error
}

const dbWriteTimeout = 10 * time.Second

// writeBatch inserts a batch with COPY. If the batch is rejected, events are
// retried one by one so that a single bad row cannot discard the whole batch.
func (el *EventLogger) writeBatch(batch []*database.Event) {
	if el.db == nil {
		return // NewDiscardLogger
	}
	writeBatchWithFallback(el.db, batch)
}

// NewDiscardLogger returns a logger that accepts events and drops them. It is
// meant for tests of components that log.
func NewDiscardLogger() *EventLogger {
	return NewEventLogger(nil, 1024, nil)
}

// NewCaptureLogger returns a logger whose events are delivered on the
// returned channel instead of being written anywhere. It is meant for tests
// of components that log; a full channel drops events like the real queue.
func NewCaptureLogger(size int) (*EventLogger, <-chan *database.Event) {
	q := make(chan *database.Event, size)
	return &EventLogger{queue: q, recordings: make(chan *database.TTYRecording, size)}, q
}

// CapturedRecordings delivers the recordings saved through a capture logger.
func (el *EventLogger) CapturedRecordings() <-chan *database.TTYRecording {
	return el.recordings
}

// SaveRecording stores a TTY recording. It is called once, when an
// interactive channel ends, from that channel's goroutine.
func (el *EventLogger) SaveRecording(rec *database.TTYRecording) {
	if rec == nil {
		return
	}
	if el.db == nil {
		if el.recordings != nil {
			select {
			case el.recordings <- rec:
			default:
			}
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbWriteTimeout)
	defer cancel()
	if err := el.db.InsertTTYRecording(ctx, rec); err != nil {
		log.Printf("Dropping TTY recording of session %s: %v\n", rec.SessionID, err)
	}
}

func writeBatchWithFallback(db eventInserter, batch []*database.Event) (written, dropped int) {
	ctx, cancel := context.WithTimeout(context.Background(), dbWriteTimeout)
	err := db.InsertEventsBatch(ctx, batch)
	cancel()
	if err == nil {
		return len(batch), 0
	}
	log.Printf("Batch insert of %d events failed (%v); retrying individually\n", len(batch), err)

	for _, evt := range batch {
		ctx, cancel := context.WithTimeout(context.Background(), dbWriteTimeout)
		err := db.InsertEvent(ctx, evt)
		cancel()
		if err != nil {
			dropped++
			log.Printf("Dropping event service=%q event_type=%q: %v\n", evt.Service, evt.EventType, err)
			continue
		}
		written++
	}
	return written, dropped
}

func (el *EventLogger) Close() {
	el.cancel()
	el.wg.Wait()
}

// validSessionID accepts the IDs produced by services.NewSessionID (and any
// other short lowercase hex token) and nothing else, so attacker input can
// never reach the session_id column.
func validSessionID(id string) bool {
	if len(id) == 0 || len(id) > 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
