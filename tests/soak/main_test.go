//go:build soak

package soak_test

import (
	"fmt"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

const (
	suite        = "soak"
	outlasting   = 3 * time.Hour
	overrun      = 2 * time.Hour
	drainBound   = 15 * time.Minute
	readyBound   = 2 * time.Minute
	sampleEvery  = 15 * time.Second
	progressEach = 15 * time.Minute
)

// What the soak declares of the backbone over what every suite shares: the
// event partitions compose.yaml deploys, and the shortest retention the backbone
// takes, so a day of events does not fill the broker's disk.
var declaredBackbone = map[string]string{
	"SEAGULL_BACKBONE_EVENTS_PARTITIONS": "12",
	"SEAGULL_BACKBONE_EVENTS_RETENTION":  "1h",
}

type soak struct {
	*harness.Installation
	duration time.Duration
	validity time.Duration
	results  string
	commit   string
	leg      string
}

var installed *soak

func TestMain(m *testing.M) {
	code, err := run(m)
	if err != nil {
		fmt.Fprintf(os.Stderr, "soak: %v\n", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func run(m *testing.M) (int, error) {
	settings := map[string]string{}
	names := []string{"BINARIES", "LOGS", "COMPOSE", "BROKERS", "EVENT_STORE", "ALERT_STORE", "RESULTS", "COMMIT"}
	leg := strings.TrimSpace(os.Getenv("SEAGULL_SOAK_LEG"))
	if leg == "" {
		names = append(names, "DURATION")
	}
	for _, name := range names {
		settings[name] = strings.TrimSpace(os.Getenv("SEAGULL_SOAK_" + name))
		if settings[name] == "" {
			return m.Run(), nil
		}
	}
	duration := legLength
	if leg == "" {
		parsed, err := time.ParseDuration(settings["DURATION"])
		if err != nil || parsed <= 0 {
			return 0, fmt.Errorf("SEAGULL_SOAK_DURATION is %q, which is no duration to soak for", settings["DURATION"])
		}
		duration = parsed
	} else if !slices.Contains(legs, leg) {
		return 0, fmt.Errorf("SEAGULL_SOAK_LEG is %q, which is none of the legs %v of a comparison", leg, legs)
	}
	material, err := os.MkdirTemp("", "seagull-soak-")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.RemoveAll(material) }()

	validity := duration + outlasting
	prepared, err := harness.Prepare(harness.Settings{
		Suite:      suite,
		Binaries:   settings["BINARIES"],
		Logs:       settings["LOGS"],
		Composer:   settings["COMPOSE"],
		Brokers:    settings["BROKERS"],
		EventStore: settings["EVENT_STORE"],
		AlertStore: settings["ALERT_STORE"],
		Material:   material,
		Validity:   validity,
		Backbone:   declaredBackbone,
	})
	if err != nil {
		return 0, err
	}
	installed = &soak{Installation: prepared, duration: duration, validity: validity, results: settings["RESULTS"], commit: settings["COMMIT"], leg: leg}

	// The run is bounded by its duration rather than by go test's timeout, so
	// SOAK_DURATION is the one knob: past it and the drain, every stack is dumped.
	watchdog := time.AfterFunc(duration+overrun, func() {
		debug.SetTraceback("all")
		panic(fmt.Sprintf("the soak ran %s past its duration of %s", overrun, duration))
	})
	defer watchdog.Stop()
	return m.Run(), nil
}

func need(t *testing.T) *soak {
	t.Helper()
	if installed == nil || installed.leg != "" {
		t.Skip("make test-soak builds the executables and starts the project this suite soaks")
	}
	return installed
}

func needLeg(t *testing.T) *soak {
	t.Helper()
	if installed == nil || installed.leg == "" {
		t.Skip("make test-soak-compare runs each leg of a comparison on stores of its own")
	}
	return installed
}
