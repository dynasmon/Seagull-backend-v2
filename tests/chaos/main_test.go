//go:build chaos

package chaos_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

// The platform every scenario fails, and the brokers only some scenarios
// reach: one through the suite's link, one on a small disk, three replicated.
type installation struct {
	*harness.Installation
	linked     string
	listener   string
	smallDisk  string
	replicated string
}

var installed *installation

func TestMain(m *testing.M) {
	code, err := run(m)
	if err != nil {
		fmt.Fprintf(os.Stderr, "chaos: %v\n", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func run(m *testing.M) (int, error) {
	settings := map[string]string{}
	for _, name := range []string{"BINARIES", "LOGS", "COMPOSE", "BROKERS", "LINKED_BROKERS", "LINKED_LISTENER", "SMALL_DISK_BROKERS", "REPLICATED_BROKERS", "EVENT_STORE", "ALERT_STORE"} {
		settings[name] = strings.TrimSpace(os.Getenv("SEAGULL_CHAOS_" + name))
		if settings[name] == "" {
			return m.Run(), nil
		}
	}
	material, err := os.MkdirTemp("", "seagull-chaos-")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.RemoveAll(material) }()

	prepared, err := harness.Prepare(harness.Settings{
		Suite:      tenant,
		Binaries:   settings["BINARIES"],
		Logs:       settings["LOGS"],
		Composer:   settings["COMPOSE"],
		Brokers:    settings["BROKERS"],
		EventStore: settings["EVENT_STORE"],
		AlertStore: settings["ALERT_STORE"],
		Material:   material,
		Validity:   24 * time.Hour,
	})
	if err != nil {
		return 0, err
	}
	installed = &installation{
		Installation: prepared,
		linked:       settings["LINKED_BROKERS"],
		listener:     settings["LINKED_LISTENER"],
		smallDisk:    settings["SMALL_DISK_BROKERS"],
		replicated:   settings["REPLICATED_BROKERS"],
	}
	return m.Run(), nil
}

func need(t *testing.T) *installation {
	t.Helper()
	if installed == nil {
		t.Skip("make test-chaos builds the executables and starts the project this suite fails")
	}
	return installed
}
