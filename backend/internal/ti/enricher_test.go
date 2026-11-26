package ti

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// redirectTransport sends every request to the test server.
type redirectTransport struct{ target string }

func (rt redirectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.URL.Scheme = "http"
	r2.URL.Host = strings.TrimPrefix(rt.target, "http://")
	return http.DefaultTransport.RoundTrip(r2)
}

func withFakeAPIs(t *testing.T, h http.HandlerFunc) {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	old := tiHTTPClient
	tiHTTPClient = &http.Client{Transport: redirectTransport{srv.URL}, Timeout: 2 * time.Second}
	t.Cleanup(func() { tiHTTPClient = old })
}

func TestNoKeysMeansUnknownNotMalicious(t *testing.T) {
	if s, ok := queryAbuseIPDB(context.Background(), "203.0.113.9", ""); ok || s != 0 {
		t.Fatalf("no key must not produce a score, got %d/%v", s, ok)
	}
	if c, ok := queryGreyNoise(context.Background(), "203.0.113.9", ""); ok || c != "unknown" {
		t.Fatalf("no key must be unknown, got %q/%v", c, ok)
	}
}

func TestProviderErrorsAreUnknown(t *testing.T) {
	withFakeAPIs(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	if _, ok := queryAbuseIPDB(context.Background(), "203.0.113.9", "k"); ok {
		t.Fatal("HTTP 429 must not yield a score")
	}
	if c, ok := queryGreyNoise(context.Background(), "203.0.113.9", "k"); ok || c != "unknown" {
		t.Fatalf("HTTP 429 must be unknown/unchecked, got %q/%v", c, ok)
	}
}

func TestProviderRealAnswers(t *testing.T) {
	withFakeAPIs(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/api/v2/check"):
			_, _ = w.Write([]byte(`{"data":{"abuseConfidenceScore":0}}`))
		case strings.HasSuffix(r.URL.Path, "/198.51.100.1"):
			w.WriteHeader(http.StatusNotFound)
		default:
			_, _ = w.Write([]byte(`{"classification":"Benign"}`))
		}
	})
	if s, ok := queryAbuseIPDB(context.Background(), "203.0.113.9", "k"); !ok || s != 0 {
		t.Fatalf("a real score of 0 must be kept, got %d/%v", s, ok)
	}
	if c, ok := queryGreyNoise(context.Background(), "203.0.113.9", "k"); !ok || c != "benign" {
		t.Fatalf("got %q/%v", c, ok)
	}
	if c, ok := queryGreyNoise(context.Background(), "198.51.100.1", "k"); !ok || c != "unknown" {
		t.Fatalf("404 = not observed: want unknown/checked, got %q/%v", c, ok)
	}
}

func TestEnrichedAbuseScoreSerializesNullWhenUnknown(t *testing.T) {
	b, _ := json.Marshal(EnrichedAttacker{IP: "203.0.113.9", GreyNoiseClass: "unknown"})
	if !strings.Contains(string(b), `"abuse_score":null`) {
		t.Fatalf("unknown score must serialize as null: %s", b)
	}
}

func TestNeedsRefresh(t *testing.T) {
	now := time.Now()
	full := `{"country":"DE","abuse_checked":true,"greynoise_checked":true}`
	noKeys := `{"country":"DE","abuse_checked":false,"greynoise_checked":false}`
	legacy := `{"country":"DE","abuse_score":83,"greynoise_class":"malicious"}`

	cases := []struct {
		name      string
		raw       string
		age       time.Duration
		abuse, gn bool
		want      bool
	}{
		{"fresh complete", full, 2 * time.Hour, true, true, false},
		{"expired complete", full, 25 * time.Hour, true, true, true},
		{"legacy fabricated entry", legacy, time.Minute, false, false, true},
		{"no keys configured, still fresh", noKeys, 5 * time.Hour, false, false, false},
		{"key added later, retry after 1h", noKeys, 2 * time.Hour, true, false, true},
		{"failed lookup, not before 1h", noKeys, 10 * time.Minute, true, true, false},
		{"missing geo", `{"country":"","abuse_checked":true,"greynoise_checked":true}`, 2 * time.Hour, true, true, true},
		{"garbage", `not json`, time.Minute, false, false, true},
	}
	for _, c := range cases {
		if got := NeedsRefresh(c.raw, now.Add(-c.age), now, c.abuse, c.gn); got != c.want {
			t.Errorf("%s: NeedsRefresh = %v, want %v", c.name, got, c.want)
		}
	}
}
