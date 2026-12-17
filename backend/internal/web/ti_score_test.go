package web

import (
	"encoding/json"
	"testing"
)

func TestAbuseScoreOfOnlyTrustsCheckedScores(t *testing.T) {
	parse := func(s string) map[string]interface{} {
		var m map[string]interface{}
		_ = json.Unmarshal([]byte(s), &m)
		return m
	}
	if _, ok := abuseScoreOf(parse(`{"abuse_score":83}`)); ok {
		t.Fatal("legacy fabricated score must be ignored")
	}
	if _, ok := abuseScoreOf(parse(`{"abuse_score":null,"abuse_checked":false}`)); ok {
		t.Fatal("unchecked score must be unknown")
	}
	if s, ok := abuseScoreOf(parse(`{"abuse_score":0,"abuse_checked":true}`)); !ok || s != 0 {
		t.Fatal("a real 0 score must be kept")
	}
}
