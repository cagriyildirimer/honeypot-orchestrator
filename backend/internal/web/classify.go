package web

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Bot / human classification of an attacker IP.
//
// The goal is the "real attacks" view: hide the internet's background
// noise (scanners, credential sprayers, self-propagating malware) and keep
// the sources where a person, or a person-driven tool, is working the
// decoy. Every verdict carries its reasons so an analyst can disagree.
//
// Signals, strongest first:
//   - Using a planted credential (breadcrumb_used): someone read our bait
//     and came back with it.
//   - Typing rhythm on a PTY: one key per packet at human intervals.
//   - Pacing: seconds of thinking between commands vs. back-to-back.
//   - Client: automation libraries (Go, paramiko, libssh, ...) vs. OpenSSH.
//   - Shape: exec-only sessions, password spraying, probes without login.

const (
	ClassHuman       = "human"
	ClassLikelyHuman = "likely_human"
	ClassUnknown     = "unknown"
	ClassBot         = "bot"
	ClassScanner     = "scanner"
)

// attackerSignals are the per-IP features the classifier reads.
type attackerSignals struct {
	DistinctPasswords   int64
	ExecCommands        int64
	InteractiveCommands int64
	BreadcrumbUsed      int64
	BreadcrumbRead      int64
	Keystrokes          int64
	BulkInputs          int64
	KeystrokeGapMs      *float64 // median over sessions
	CommandGapSec       *float64 // median pause between interactive commands
	ClientVersions      []string
}

var botClientRe = regexp.MustCompile(`(?i)SSH-2\.0-(Go|paramiko|libssh|AsyncSSH|JSCH|ZGrab|Twisted|russh|sshlib|Erlang|Nmap|SSHJ|PUTTY_Release_0\.[0-5][0-9]\b)|masscan|scanner`)

// classifyAttacker returns the class, a score (positive = human) and the
// reasons behind it.
func classifyAttacker(a attackerSummary, s attackerSignals) (string, int, []string) {
	score := 0
	var reasons []string
	add := func(points int, format string, args ...interface{}) {
		score += points
		sign := "+"
		if points < 0 {
			sign = ""
		}
		reasons = append(reasons, fmt.Sprintf("%s%d %s", sign, points, fmt.Sprintf(format, args...)))
	}

	if s.BreadcrumbUsed > 0 {
		add(100, "logged in with a planted (bait) credential")
	}
	if s.BreadcrumbRead > 0 {
		add(20, "read bait files")
	}

	if s.Keystrokes >= 20 && s.KeystrokeGapMs != nil {
		switch gap := *s.KeystrokeGapMs; {
		case gap >= 60 && gap <= 2500:
			add(50, "typed key by key (median %.0f ms between keys)", gap)
		case gap < 25:
			add(-20, "keystrokes %.0f ms apart, too fast for a person", gap)
		}
	}
	if s.InteractiveCommands > 0 && s.Keystrokes == 0 && s.BulkInputs > 0 {
		add(-5, "sent whole lines instead of keystrokes")
	}

	if s.InteractiveCommands >= 3 && s.CommandGapSec != nil {
		switch gap := *s.CommandGapSec; {
		case gap >= 2:
			add(25, "paused %.1f s between commands (median)", gap)
		case gap < 0.5:
			add(-25, "commands %.2f s apart (median), scripted", gap)
		}
	}
	if s.ExecCommands > 0 && s.InteractiveCommands == 0 {
		add(-25, "only non-interactive exec commands")
	}

	for _, v := range s.ClientVersions {
		if botClientRe.MatchString(v) {
			add(-30, "client %q is an automation library", v)
			break
		}
	}

	switch {
	case s.DistinctPasswords > 10:
		add(-30, "tried %d different passwords (spraying)", s.DistinctPasswords)
	case s.DistinctPasswords > 3 && a.Logins == 0:
		add(-10, "tried %d passwords without getting in", s.DistinctPasswords)
	}

	class := ClassUnknown
	switch {
	case score >= 60:
		class = ClassHuman
	case score >= 25:
		class = ClassLikelyHuman
	case score <= -25:
		class = ClassBot
	case a.Logins == 0 && a.Commands == 0 && a.LoginAttempts == 0 && s.BreadcrumbRead == 0:
		if a.Payloads > 0 {
			class = ClassBot
			reasons = append(reasons, "sent exploit payloads without ever logging in")
		} else {
			class = ClassScanner
			reasons = append(reasons, "only probed services")
		}
	}
	if len(reasons) == 0 {
		reasons = []string{"not enough activity to tell"}
	}
	return class, score, reasons
}

// classFilter reports whether class passes the ?class= filter. "real" is
// the default analyst view: people and probable people.
func classFilter(filter, class string) bool {
	switch strings.ToLower(filter) {
	case "", "all":
		return true
	case "real":
		return class == ClassHuman || class == ClassLikelyHuman
	case "noise":
		return class == ClassBot || class == ClassScanner
	}
	return strings.EqualFold(filter, class)
}

// commandPacing returns, per IP, the median pause in seconds between
// consecutive interactive commands within a session.
func (s *Server) commandPacing(ctx context.Context, ips []string, since time.Time) (map[string]float64, error) {
	out := map[string]float64{}
	if len(ips) == 0 {
		return out, nil
	}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT src_ip, percentile_cont(0.5) WITHIN GROUP (ORDER BY gap)
		FROM (
			SELECT src_ip, EXTRACT(EPOCH FROM timestamp - LAG(timestamp) OVER (PARTITION BY session_id ORDER BY timestamp, id)) AS gap
			FROM events
			WHERE timestamp >= $1 AND src_ip = ANY($2) AND session_id IS NOT NULL
				AND event_type IN ('ssh_command', 'telnet_command')
				AND COALESCE(details->>'mode', '') = ''
		) g
		WHERE gap IS NOT NULL
		GROUP BY src_ip`, since, ips)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ip string
		var gap float64
		if err := rows.Scan(&ip, &gap); err == nil {
			out[ip] = gap
		}
	}
	return out, rows.Err()
}

// classify fills the class fields of every summary.
func (s *Server) classify(ctx context.Context, list []attackerSummary, since time.Time) error {
	var need []string
	for _, a := range list {
		if a.signals.InteractiveCommands >= 3 {
			need = append(need, a.IP)
		}
	}
	pacing, err := s.commandPacing(ctx, need, since)
	if err != nil {
		return err
	}
	for i := range list {
		if g, ok := pacing[list[i].IP]; ok {
			list[i].signals.CommandGapSec = &g
		}
		list[i].Class, list[i].ClassScore, list[i].ClassReasons = classifyAttacker(list[i], list[i].signals)
	}
	return nil
}
