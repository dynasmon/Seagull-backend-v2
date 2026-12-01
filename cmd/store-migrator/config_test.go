package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
)

func loaded(t *testing.T, environment map[string]string) (configuration, error) {
	t.Helper()
	base := map[string]string{"SEAGULL_EVENT_STORE_ADDRESS": "clickhouse:9000"}
	for key, value := range environment {
		base[key] = value
	}
	return load(config.New(func(key string) (string, bool) {
		value, given := base[key]
		return value, given
	}))
}

// Every component's user is made here and nowhere else, so a run that is not
// given their passwords is refused rather than leaving them to the
// administrator.
func TestTheMigratorIsGivenEveryComponentsPasswordAndReachesTheStoreAsItsAdministrator(t *testing.T) {
	if _, err := loaded(t, nil); err == nil || !strings.Contains(err.Error(), "SEAGULL_STORE_PRINCIPALS_DIR") {
		t.Errorf("a run without the principals: %v", err)
	}
	directory := t.TempDir()
	settings, err := loaded(t, map[string]string{"SEAGULL_STORE_PRINCIPALS_DIR": directory})
	if err != nil {
		t.Fatalf("a run with the principals: %v", err)
	}
	if settings.principals != directory || settings.store.User != "seagull" {
		t.Errorf("read the principals from %q and reached the store as %q", settings.principals, settings.store.User)
	}
}

func TestEveryGrantedComponentsPasswordIsReadAndNothingElse(t *testing.T) {
	directory := t.TempDir()
	for name, content := range map[string]string{"query-api": "read only\n", "audit-writer": "insert only", "event-writer": ""} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read, err := passwords(directory, []clickhouse.Grant{{Component: clickhouse.QueryAPI}, {Component: clickhouse.AuditWriter}})
	if err != nil {
		t.Fatalf("read the passwords: %v", err)
	}
	if len(read) != 2 || read[clickhouse.QueryAPI].Reveal() != "read only" || read[clickhouse.AuditWriter].Reveal() != "insert only" {
		t.Errorf("read %d passwords", len(read))
	}
	if _, err := passwords(directory, []clickhouse.Grant{{Component: clickhouse.EventWriter}}); err == nil {
		t.Error("an empty password was read")
	}
}
