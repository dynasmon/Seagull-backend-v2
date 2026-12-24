package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
)

func environment(t *testing.T, set map[string]string) *config.Parser {
	t.Helper()

	values := map[string]string{
		"SEAGULL_QUERY_STORE_ADDRESS":     "127.0.0.1:9000",
		"SEAGULL_BACKBONE_BROKERS":        "127.0.0.1:9092",
		"SEAGULL_BACKBONE_SASL_MECHANISM": "none",
		"SEAGULL_BACKBONE_DURABILITY":     "development",
	}
	for _, key := range []string{"SEAGULL_QUERY_API_TLS_CERT", "SEAGULL_QUERY_API_TLS_KEY", "SEAGULL_QUERY_API_CALLER_CA", "SEAGULL_QUERY_API_POLICY", "SEAGULL_QUERY_API_AUDIT_PUBLIC_KEY"} {
		path := filepath.Join(t.TempDir(), key)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatalf("write %s: %v", key, err)
		}
		values[key] = path
	}
	for key, value := range set {
		values[key] = value
	}
	return config.New(func(key string) (string, bool) {
		value, given := values[key]
		return value, given
	})
}

func TestAnAnalystRateLimitIsAtLeastOneOrTurnedOffInWords(t *testing.T) {
	if _, err := load(environment(t, map[string]string{"SEAGULL_QUERY_API_RATE_PER_SECOND": "0"})); err == nil ||
		!strings.Contains(err.Error(), "SEAGULL_QUERY_API_RATE_PER_SECOND") {
		t.Errorf("a rate of zero was answered %v, and zero used to turn the limiter off without a word", err)
	}

	limited, err := load(environment(t, nil))
	if err != nil || !limited.rateLimited || limited.ratePerSecond != 10 {
		t.Errorf("a query plane configured with nothing limits each caller to %.0f questions a second, limited=%v (%v)",
			limited.ratePerSecond, limited.rateLimited, err)
	}

	off, err := load(environment(t, map[string]string{"SEAGULL_QUERY_API_RATE_PER_SECOND": "unlimited"}))
	if err != nil || off.rateLimited {
		t.Errorf("a query plane told unlimited is limited=%v (%v)", off.rateLimited, err)
	}
}

func TestTheReadPlaneIsToldWhereTheAuditTopicIs(t *testing.T) {
	if _, err := load(config.New(func(key string) (string, bool) {
		return map[string]string{"SEAGULL_QUERY_STORE_ADDRESS": "127.0.0.1:9000"}[key], key == "SEAGULL_QUERY_STORE_ADDRESS"
	})); err == nil || !strings.Contains(err.Error(), "SEAGULL_BACKBONE_BROKERS") {
		t.Errorf("a read plane with no backbone to record its questions on was configured: %v", err)
	}
}
