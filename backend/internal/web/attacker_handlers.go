package web

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"honeypot-orchestrator/backend/internal/database"
)

// Attacker tracking API.
//
//	GET /api/attackers               every source seen in a time window
//	GET /api/attackers/{ip}          one attacker: summary, sessions, credentials, fingerprints, TI
//	GET /api/attackers/{ip}/timeline every event of that attacker, oldest first
//	GET /api/sessions/{id}           one connection, step by step
//
// Timestamps are RFC 3339 with milliseconds so the panel can show the pace of
// an attacker (seconds between commands).

const (
	attackerTimeFormat    = "2006-01-02T15:04:05.000Z07:00"
	defaultAttackerHours  = 24
	defaultProfileHours   = 24 * 30
	maxAttackerHours      = 24 * 3650
	defaultTimelineLimit  = 1000
	maxTimelineLimit      = 5000
	maxSessionEvents      = 10000
	maxAttackerSessions   = 500
	maxAttackerCreds      = 200
	maxAttackerPrints     = 50
	defaultAttackersLimit = 100
	maxAttackersLimit     = 1000
)

// Event types that count as an attacker typing or sending a command.
var commandEventTypes = []string{"ssh_command", "telnet_command", "command_execution", "sql_query"}

// panelServicesSQL lists the services that log the panel's own activity
// (admin logins, daemon lifecycle). They are not attacker traffic.
const panelServicesSQL = "web,orchestrator,system"

// Event types that carry a username/password pair.
var credentialEventTypes = []string{"login_attempt", "login_success", "credential_attempt"}

// attackerAggregateSQL is shared by the list and the profile. $1 is the
// window start, $2 the command event types; callers append WHERE/GROUP parts.
const attackerAggregateSQL = `
SELECT src_ip,
	MIN(timestamp), MAX(timestamp),
	COUNT(*),
	COUNT(DISTINCT session_id),
	ARRAY_AGG(DISTINCT service ORDER BY service),
	COUNT(*) FILTER (WHERE event_type IN ('login_attempt', 'credential_attempt')),
	COUNT(*) FILTER (WHERE event_type = 'login_success'),
	COUNT(*) FILTER (WHERE event_type = ANY($2)),
	COUNT(*) FILTER (WHERE event_type = 'captured_payload'),
	COUNT(*) FILTER (WHERE event_type = 'sandbox_started'),
	-- classifier signals (see classify.go)
	COUNT(DISTINCT details->>'password') FILTER (WHERE event_type IN ('login_attempt', 'credential_attempt')),
	COUNT(*) FILTER (WHERE event_type = ANY($2) AND details->>'mode' = 'exec'),
	COUNT(*) FILTER (WHERE event_type IN ('ssh_command', 'telnet_command') AND COALESCE(details->>'mode', '') = ''),
	COUNT(*) FILTER (WHERE event_type = 'breadcrumb_used'),
	COUNT(*) FILTER (WHERE event_type = 'breadcrumb_read'),
	COALESCE(SUM((details->>'input_keystrokes')::bigint) FILTER (WHERE event_type = 'tty_input_profile'), 0),
	COALESCE(SUM((details->>'input_bulk')::bigint) FILTER (WHERE event_type = 'tty_input_profile'), 0),
	percentile_cont(0.5) WITHIN GROUP (ORDER BY (details->>'keystroke_gap_ms')::float8)
		FILTER (WHERE event_type = 'tty_input_profile' AND details ? 'keystroke_gap_ms'),
	ARRAY_REMOVE(ARRAY_AGG(DISTINCT details->>'client_version') FILTER (WHERE event_type = 'ssh_client_fingerprint'), NULL)
FROM events
WHERE timestamp >= $1 AND src_ip IS NOT NULL AND src_ip <> ''
	AND service <> ALL('{` + panelServicesSQL + `}')`

type attackerSummary struct {
	IP            string   `json:"ip"`
	FirstSeen     string   `json:"first_seen"`
	LastSeen      string   `json:"last_seen"`
	Events        int64    `json:"events"`
	Sessions      int64    `json:"sessions"`
	Services      []string `json:"services"`
	LoginAttempts int64    `json:"login_attempts"`
	Logins        int64    `json:"logins"`
	Commands      int64    `json:"commands"`
	Payloads      int64    `json:"payloads"`
	Sandboxes     int64    `json:"sandboxes"`
	Class         string   `json:"class"`
	ClassScore    int      `json:"class_score"`
	ClassReasons  []string `json:"class_reasons"`

	signals attackerSignals
}

func scanAttackerSummary(row pgx.Row) (attackerSummary, error) {
	var a attackerSummary
	var first, last time.Time
	err := row.Scan(&a.IP, &first, &last, &a.Events, &a.Sessions, &a.Services,
		&a.LoginAttempts, &a.Logins, &a.Commands, &a.Payloads, &a.Sandboxes,
		&a.signals.DistinctPasswords, &a.signals.ExecCommands, &a.signals.InteractiveCommands,
		&a.signals.BreadcrumbUsed, &a.signals.BreadcrumbRead,
		&a.signals.Keystrokes, &a.signals.BulkInputs, &a.signals.KeystrokeGapMs, &a.signals.ClientVersions)
	a.FirstSeen = first.UTC().Format(attackerTimeFormat)
	a.LastSeen = last.UTC().Format(attackerTimeFormat)
	if a.Services == nil {
		a.Services = []string{}
	}
	return a, err
}

// windowStart turns ?hours= into a lower time bound.
func windowStart(r *http.Request, def int) time.Time {
	hours := safeInt(r.URL.Query().Get("hours"), def, 1, maxAttackerHours)
	return time.Now().Add(-time.Duration(hours) * time.Hour)
}

// attackerIPParam returns the canonical form of the {ip} URL parameter, or
// "" when it is not an IP address.
func attackerIPParam(r *http.Request) string {
	ip := net.ParseIP(chi.URLParam(r, "ip"))
	if ip == nil {
		return ""
	}
	return ip.String()
}

// validSessionIDParam accepts the IDs produced by services.NewSessionID.
func validSessionIDParam(id string) bool {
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

// attackerSortColumns maps ?sort= to an ORDER BY expression (whitelist).
var attackerSortColumns = map[string]string{
	"last_seen": "MAX(timestamp) DESC",
	"events":    "COUNT(*) DESC",
	"commands":  "COUNT(*) FILTER (WHERE event_type = ANY($2)) DESC",
	"logins":    "COUNT(*) FILTER (WHERE event_type = 'login_success') DESC",
	"sessions":  "COUNT(DISTINCT session_id) DESC",
}

func (s *Server) HandleAttackers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	since := windowStart(r, defaultAttackerHours)
	limit := safeInt(q.Get("limit"), defaultAttackersLimit, 1, maxAttackersLimit)
	order, ok := attackerSortColumns[q.Get("sort")]
	if !ok {
		order = attackerSortColumns["last_seen"]
	}

	classParam := q.Get("class")
	sqlLimit := limit
	if classParam != "" && classParam != "all" {
		// Classes are decided after the query; fetch the whole window.
		sqlLimit = maxAttackersLimit
	}
	args := []interface{}{since, commandEventTypes, sqlLimit}
	query := attackerAggregateSQL
	if svc := q.Get("service"); svc != "" {
		args = append(args, svc)
		query += " AND service = $4"
	}
	query += " GROUP BY src_ip ORDER BY " + order + ", src_ip LIMIT $3"

	rows, err := s.db.Pool.Query(r.Context(), query, args...)
	if err != nil {
		JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer rows.Close()

	attackers := []attackerSummary{}
	for rows.Next() {
		a, err := scanAttackerSummary(rows)
		if err != nil {
			log.Println("Error scanning attacker row:", err)
			continue
		}
		attackers = append(attackers, a)
	}
	if err := rows.Err(); err != nil {
		JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	rows.Close()
	if err := s.classify(r.Context(), attackers, since); err != nil {
		JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	counts := map[string]int{}
	kept := attackers[:0]
	for _, a := range attackers {
		counts[a.Class]++
		if classFilter(classParam, a.Class) && len(kept) < limit {
			kept = append(kept, a)
		}
	}
	JSONResponse(w, http.StatusOK, map[string]interface{}{
		"since":     since.UTC().Format(attackerTimeFormat),
		"attackers": kept,
		"classes":   counts,
	})
}

type attackerSession struct {
	SessionID     string  `json:"session_id"`
	Service       string  `json:"service"`
	SrcPort       *int    `json:"src_port"`
	Start         string  `json:"start"`
	End           string  `json:"end"`
	DurationMs    *int64  `json:"duration_ms"`
	Events        int64   `json:"events"`
	Commands      int64   `json:"commands"`
	LoggedIn      bool    `json:"logged_in"`
	Username      *string `json:"username"`
	ClientVersion *string `json:"client_version"`
	HASSH         *string `json:"hassh"`
	Closed        bool    `json:"closed"`
}

// sessionSummarySQL aggregates events per session. $1 command types; the
// caller appends the WHERE clause.
const sessionSummarySQL = `
SELECT session_id,
	MIN(service), MIN(src_port),
	MIN(timestamp), MAX(timestamp),
	MAX(CASE WHEN details->>'duration_ms' ~ '^[0-9]{1,15}$' THEN (details->>'duration_ms')::bigint END)
		FILTER (WHERE event_type = 'session_end'),
	COUNT(*) FILTER (WHERE event_type <> 'session_end'),
	COUNT(*) FILTER (WHERE event_type = ANY($1)),
	BOOL_OR(event_type = 'login_success'),
	MAX(details->>'username') FILTER (WHERE event_type = 'login_success'),
	MAX(details->>'client_version') FILTER (WHERE event_type = 'ssh_client_fingerprint'),
	MAX(details->>'hassh') FILTER (WHERE event_type = 'ssh_client_fingerprint'),
	BOOL_OR(event_type = 'session_end')
FROM events
WHERE session_id IS NOT NULL`

func scanAttackerSession(row pgx.Row) (attackerSession, error) {
	var a attackerSession
	var start, end time.Time
	err := row.Scan(&a.SessionID, &a.Service, &a.SrcPort, &start, &end, &a.DurationMs,
		&a.Events, &a.Commands, &a.LoggedIn, &a.Username, &a.ClientVersion, &a.HASSH, &a.Closed)
	a.Start = start.UTC().Format(attackerTimeFormat)
	a.End = end.UTC().Format(attackerTimeFormat)
	return a, err
}

type attackerCredential struct {
	Service   string `json:"service"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	Succeeded bool   `json:"succeeded"`
	Count     int64  `json:"count"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
}

type attackerFingerprint struct {
	ClientVersion string `json:"client_version"`
	HASSH         string `json:"hassh"`
	Count         int64  `json:"count"`
	LastSeen      string `json:"last_seen"`
}

func (s *Server) HandleAttacker(w http.ResponseWriter, r *http.Request) {
	ip := attackerIPParam(r)
	if ip == "" {
		JSONResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid ip"})
		return
	}
	ctx := r.Context()
	since := windowStart(r, defaultProfileHours)

	summary, err := scanAttackerSummary(s.db.Pool.QueryRow(ctx,
		attackerAggregateSQL+" AND src_ip = $3 GROUP BY src_ip", since, commandEventTypes, ip))
	if err == pgx.ErrNoRows {
		JSONResponse(w, http.StatusNotFound, map[string]string{"error": "no events for this ip in the window"})
		return
	}
	if err != nil {
		JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	one := []attackerSummary{summary}
	if err := s.classify(ctx, one, since); err != nil {
		JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	summary = one[0]

	sessions, err := s.attackerSessions(ctx, ip, since)
	if err != nil {
		JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	creds, err := s.attackerCredentials(ctx, ip, since)
	if err != nil {
		JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	prints, err := s.attackerFingerprints(ctx, ip, since)
	if err != nil {
		JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	var threatIntel interface{}
	if ti, err := s.db.GetThreatIntelBulk(ctx, []string{ip}); err == nil {
		if entry, ok := ti[ip]; ok {
			var parsed interface{}
			if json.Unmarshal([]byte(entry.Data), &parsed) == nil {
				threatIntel = parsed
			}
		}
	}

	JSONResponse(w, http.StatusOK, map[string]interface{}{
		"since":        since.UTC().Format(attackerTimeFormat),
		"attacker":     summary,
		"blocked":      s.defense != nil && s.defense.IsBlacklisted(ip),
		"sessions":     sessions,
		"credentials":  creds,
		"fingerprints": prints,
		"threat_intel": threatIntel,
	})
}

func (s *Server) attackerSessions(ctx context.Context, ip string, since time.Time) ([]attackerSession, error) {
	rows, err := s.db.Pool.Query(ctx,
		sessionSummarySQL+" AND src_ip = $2 AND timestamp >= $3 GROUP BY session_id ORDER BY MIN(timestamp) DESC LIMIT $4",
		commandEventTypes, ip, since, maxAttackerSessions)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []attackerSession{}
	for rows.Next() {
		a, err := scanAttackerSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Server) attackerCredentials(ctx context.Context, ip string, since time.Time) ([]attackerCredential, error) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT service, COALESCE(details->>'username', ''), COALESCE(details->>'password', ''),
			BOOL_OR(event_type = 'login_success'),
			-- login_success repeats the accepted attempt; count attempts only.
			GREATEST(COUNT(*) FILTER (WHERE event_type <> 'login_success'), 1),
			MIN(timestamp), MAX(timestamp)
		FROM events
		WHERE src_ip = $1 AND timestamp >= $2 AND event_type = ANY($3)
			AND service <> ALL('{`+panelServicesSQL+`}')
			AND (details ? 'username' OR details ? 'password')
		GROUP BY 1, 2, 3
		ORDER BY MIN(timestamp)
		LIMIT $4`, ip, since, credentialEventTypes, maxAttackerCreds)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []attackerCredential{}
	for rows.Next() {
		var c attackerCredential
		var first, last time.Time
		if err := rows.Scan(&c.Service, &c.Username, &c.Password, &c.Succeeded, &c.Count, &first, &last); err != nil {
			return nil, err
		}
		c.FirstSeen = first.UTC().Format(attackerTimeFormat)
		c.LastSeen = last.UTC().Format(attackerTimeFormat)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Server) attackerFingerprints(ctx context.Context, ip string, since time.Time) ([]attackerFingerprint, error) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT COALESCE(details->>'client_version', ''), COALESCE(details->>'hassh', ''), COUNT(*), MAX(timestamp)
		FROM events
		WHERE src_ip = $1 AND timestamp >= $2 AND event_type = 'ssh_client_fingerprint'
		GROUP BY 1, 2
		ORDER BY MAX(timestamp) DESC
		LIMIT $3`, ip, since, maxAttackerPrints)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []attackerFingerprint{}
	for rows.Next() {
		var f attackerFingerprint
		var last time.Time
		if err := rows.Scan(&f.ClientVersion, &f.HASSH, &f.Count, &last); err != nil {
			return nil, err
		}
		f.LastSeen = last.UTC().Format(attackerTimeFormat)
		out = append(out, f)
	}
	return out, rows.Err()
}

const timelineEventSQL = `SELECT id, timestamp, service, event_type, src_ip, src_port, summary, details, session_id FROM events`

func (s *Server) queryTimeline(ctx context.Context, query string, args ...interface{}) ([]map[string]interface{}, error) {
	rows, err := s.db.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []map[string]interface{}{}
	for rows.Next() {
		var evt database.Event
		if err := rows.Scan(&evt.ID, &evt.Timestamp, &evt.Service, &evt.EventType, &evt.SrcIP,
			&evt.SrcPort, &evt.Summary, &evt.Details, &evt.SessionID); err != nil {
			return nil, err
		}
		m := formatEventMap(evt)
		m["timestamp"] = evt.Timestamp.UTC().Format(attackerTimeFormat)
		events = append(events, m)
	}
	return events, rows.Err()
}

// HandleAttackerTimeline returns an attacker's events across every service,
// oldest first. UDP events (LLMNR, NBT-NS, DNS) have no session and their
// source address can be spoofed.
func (s *Server) HandleAttackerTimeline(w http.ResponseWriter, r *http.Request) {
	ip := attackerIPParam(r)
	if ip == "" {
		JSONResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid ip"})
		return
	}
	q := r.URL.Query()
	since := windowStart(r, defaultProfileHours)
	limit := safeInt(q.Get("limit"), defaultTimelineLimit, 1, maxTimelineLimit)
	page := safeInt(q.Get("page"), 1, 1, 1000000)

	events, err := s.queryTimeline(r.Context(),
		timelineEventSQL+" WHERE src_ip = $1 AND timestamp >= $2 AND service <> ALL('{"+panelServicesSQL+"}') ORDER BY timestamp, id LIMIT $3 OFFSET $4",
		ip, since, limit+1, (page-1)*limit)
	if err != nil {
		JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	hasMore := len(events) > limit
	if hasMore {
		events = events[:limit]
	}
	JSONResponse(w, http.StatusOK, map[string]interface{}{
		"ip":       ip,
		"since":    since.UTC().Format(attackerTimeFormat),
		"page":     page,
		"has_more": hasMore,
		"events":   events,
	})
}

func (s *Server) HandleSessionDetail(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !validSessionIDParam(id) {
		JSONResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid session id"})
		return
	}
	ctx := r.Context()

	summary, err := scanAttackerSession(s.db.Pool.QueryRow(ctx,
		sessionSummarySQL+" AND session_id = $2 GROUP BY session_id", commandEventTypes, id))
	if err == pgx.ErrNoRows {
		JSONResponse(w, http.StatusNotFound, map[string]string{"error": "session not found"})
		return
	}
	if err != nil {
		JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	events, err := s.queryTimeline(ctx,
		timelineEventSQL+" WHERE session_id = $1 ORDER BY timestamp, id LIMIT $2", id, maxSessionEvents+1)
	if err != nil {
		JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	truncated := len(events) > maxSessionEvents
	if truncated {
		events = events[:maxSessionEvents]
	}

	var srcIP interface{}
	if len(events) > 0 {
		srcIP = events[0]["src_ip"]
	}
	recs, err := s.db.GetTTYRecordings(ctx, id, false)
	if err != nil {
		log.Println("Error listing TTY recordings:", err)
	}
	if recs == nil {
		recs = []*database.TTYRecording{}
	}

	JSONResponse(w, http.StatusOK, map[string]interface{}{
		"recordings": recs,
		"session":    summary,
		"src_ip":     srcIP,
		"truncated":  truncated,
		"events":     events,
	})
}

// maxCastBytes bounds a decompressed recording served to the panel (the
// recorder keeps at most services.TTYMaxFrameBytes of frames plus a header).
const maxCastBytes = 2 << 20

// HandleSessionTTY returns the keystroke recordings of a session.
//
//	GET /api/sessions/{id}/tty            JSON: [{meta, header, frames}]
//	GET /api/sessions/{id}/tty?download=N asciicast v2 file of recording N
func (s *Server) HandleSessionTTY(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !validSessionIDParam(id) {
		JSONResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid session id"})
		return
	}
	recs, err := s.db.GetTTYRecordings(r.Context(), id, true)
	if err != nil {
		JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	if dl := r.URL.Query().Get("download"); dl != "" {
		n := safeInt(dl, -1, 0, len(recs)-1)
		if n < 0 || n >= len(recs) {
			JSONResponse(w, http.StatusNotFound, map[string]string{"error": "recording not found"})
			return
		}
		cast, err := gunzipBounded(recs[n].CastGz, maxCastBytes)
		if err != nil {
			JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/x-asciicast")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="session-%s-%d.cast"`, id, n))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(cast)
		return
	}

	out := []map[string]interface{}{}
	for _, rec := range recs {
		cast, err := gunzipBounded(rec.CastGz, maxCastBytes)
		if err != nil {
			log.Printf("Skipping unreadable TTY recording %d: %v\n", rec.ID, err)
			continue
		}
		header, frames := parseCast(cast)
		rec.CastGz = nil
		out = append(out, map[string]interface{}{
			"meta":   rec,
			"header": header,
			"frames": frames,
		})
	}
	JSONResponse(w, http.StatusOK, map[string]interface{}{"session_id": id, "recordings": out})
}

func gunzipBounded(data []byte, max int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > max {
		return nil, fmt.Errorf("recording exceeds %d bytes", max)
	}
	return out, nil
}

// parseCast splits an asciicast v2 document into its header and frames.
func parseCast(cast []byte) (map[string]interface{}, []json.RawMessage) {
	lines := bytes.Split(cast, []byte{'\n'})
	header := map[string]interface{}{}
	frames := []json.RawMessage{}
	for i, line := range lines {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if i == 0 {
			_ = json.Unmarshal(line, &header)
			continue
		}
		if json.Valid(line) {
			frames = append(frames, json.RawMessage(line))
		}
	}
	return header, frames
}
