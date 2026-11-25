package logger

import (
	"strings"
	"unicode/utf8"
)

// Postgres rejects NUL characters in TEXT columns and in JSONB (\u0000), and
// rejects invalid UTF-8 in TEXT. Attacker-controlled input (credentials,
// commands, payload fragments, Telnet IAC bytes, ...) routinely contains both,
// and a single bad value used to make the whole COPY batch fail.

// nulReplacement keeps the evidence visible instead of silently dropping it.
const nulReplacement = `\x00`

// sanitizeText makes a string safe for Postgres TEXT/JSONB storage.
func sanitizeText(s string) string {
	if utf8.ValidString(s) && !strings.ContainsRune(s, 0) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			// Preserve the raw byte value in a readable form.
			b.WriteString(`\x`)
			b.WriteByte("0123456789abcdef"[s[i]>>4])
			b.WriteByte("0123456789abcdef"[s[i]&0x0f])
		case r == 0:
			b.WriteString(nulReplacement)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// sanitizeValue recursively sanitizes strings inside event detail values.
func sanitizeValue(v interface{}) interface{} {
	switch t := v.(type) {
	case string:
		return sanitizeText(t)
	case []string:
		out := make([]string, len(t))
		for i, s := range t {
			out[i] = sanitizeText(s)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, e := range t {
			out[i] = sanitizeValue(e)
		}
		return out
	case map[string]interface{}:
		out := make(map[string]interface{}, len(t))
		for k, e := range t {
			out[sanitizeText(k)] = sanitizeValue(e)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(t))
		for k, e := range t {
			out[sanitizeText(k)] = sanitizeText(e)
		}
		return out
	default:
		// Numbers, bools, nil, []byte (base64-encoded by encoding/json), etc.
		return v
	}
}
