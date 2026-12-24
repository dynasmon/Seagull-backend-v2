package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
)

func environment(t *testing.T, set map[string]string) *config.Parser {
	t.Helper()

	values := map[string]string{
		"SEAGULL_BACKBONE_BROKERS":        "127.0.0.1:9092",
		"SEAGULL_BACKBONE_SASL_MECHANISM": "none",
		"SEAGULL_BACKBONE_DURABILITY":     "development",
	}
	for _, key := range []string{"SEAGULL_GATEWAY_TLS_CERT", "SEAGULL_GATEWAY_TLS_KEY", "SEAGULL_GATEWAY_AGENT_CA"} {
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

func TestAGatewayIsNamedNoLongerThanTheNameEveryEventRecords(t *testing.T) {
	for name, tested := range map[string]struct {
		id     string
		starts bool
	}{
		"unnamed":           {id: "", starts: true},
		"at the longest":    {id: strings.Repeat("g", 64), starts: true},
		"one byte too long": {id: strings.Repeat("g", 65), starts: false},
	} {
		t.Run(name, func(t *testing.T) {
			loaded, err := load(environment(t, map[string]string{"SEAGULL_GATEWAY_ID": tested.id}))
			if started := err == nil; started != tested.starts {
				t.Fatalf("a gateway named %q started=%v (%v), and every event it admits records the name it was given", tested.id, started, err)
			}
			if tested.starts && loaded.admissionRules.Gateway == "" {
				t.Fatal("the gateway records no name on the events it admits")
			}
		})
	}
}

func TestAGatewayRateLimitIsAtLeastOneOrTurnedOffInWords(t *testing.T) {
	if _, err := load(environment(t, map[string]string{"SEAGULL_GATEWAY_RATE_PER_SECOND": "0"})); err == nil ||
		!strings.Contains(err.Error(), "SEAGULL_GATEWAY_RATE_PER_SECOND") {
		t.Errorf("a rate of zero was answered %v, and zero used to turn the limiter off without a word", err)
	}

	limited, err := load(environment(t, nil))
	if err != nil || !limited.rateLimited || limited.ratePerSecond != 200 {
		t.Errorf("a gateway configured with nothing limits each agent to %.0f batches a second, limited=%v (%v)",
			limited.ratePerSecond, limited.rateLimited, err)
	}

	off, err := load(environment(t, map[string]string{"SEAGULL_GATEWAY_RATE_PER_SECOND": "unlimited"}))
	if err != nil || off.rateLimited {
		t.Errorf("a gateway told unlimited is limited=%v (%v)", off.rateLimited, err)
	}
}

func TestARosterGoesStaleOnlyOnceTwoConfirmationsWereMissed(t *testing.T) {
	loaded, err := load(environment(t, nil))
	if err != nil || loaded.rosterCheck != 5*time.Second || loaded.rosterStale != 30*time.Second {
		t.Fatalf("a gateway configured with nothing confirms its roster every %s and goes stale after %s (%v)",
			loaded.rosterCheck, loaded.rosterStale, err)
	}
	if _, err := load(environment(t, map[string]string{
		"SEAGULL_GATEWAY_ROSTER_CHECK_INTERVAL": "20s",
		"SEAGULL_GATEWAY_ROSTER_STALE_AFTER":    "30s",
	})); err == nil || !strings.Contains(err.Error(), "SEAGULL_GATEWAY_ROSTER_STALE_AFTER") {
		t.Errorf("a roster that would go stale after one missed confirmation was answered %v", err)
	}
}

func TestAGatewayAsksForAReportEveryIntervalItIsToldWithinTheContract(t *testing.T) {
	unset, err := load(environment(t, nil))
	if err != nil || unset.statusRules.Interval != time.Minute {
		t.Errorf("a gateway configured with nothing asks for a report every %s (%v)", unset.statusRules.Interval, err)
	}
	told, err := load(environment(t, map[string]string{"SEAGULL_GATEWAY_STATUS_INTERVAL": "5m"}))
	if err != nil || told.statusRules.Interval != 5*time.Minute {
		t.Errorf("a gateway told 5m asks for a report every %s (%v)", told.statusRules.Interval, err)
	}
	for _, outside := range []string{"9s", "61m"} {
		if _, err := load(environment(t, map[string]string{"SEAGULL_GATEWAY_STATUS_INTERVAL": outside})); err == nil ||
			!strings.Contains(err.Error(), "SEAGULL_GATEWAY_STATUS_INTERVAL") {
			t.Errorf("a gateway told to ask for a report every %s, which no report may announce, was answered %v", outside, err)
		}
	}
}

func TestAGatewayToleratesAReplacedCertificateForAShortDeclaredWhile(t *testing.T) {
	unset, err := load(environment(t, nil))
	if err != nil || unset.replacedTolerance != time.Minute {
		t.Errorf("a gateway configured with nothing tolerates a replaced certificate for %s (%v)", unset.replacedTolerance, err)
	}
	told, err := load(environment(t, map[string]string{"SEAGULL_GATEWAY_REPLACED_CERTIFICATE_TOLERANCE": "2m"}))
	if err != nil || told.replacedTolerance != 2*time.Minute {
		t.Errorf("a gateway told 2m tolerates a replaced certificate for %s (%v)", told.replacedTolerance, err)
	}
	for _, outside := range []string{"4s", "11m"} {
		if _, err := load(environment(t, map[string]string{"SEAGULL_GATEWAY_REPLACED_CERTIFICATE_TOLERANCE": outside})); err == nil ||
			!strings.Contains(err.Error(), "SEAGULL_GATEWAY_REPLACED_CERTIFICATE_TOLERANCE") {
			t.Errorf("a tolerance of %s was answered %v", outside, err)
		}
	}
}

func TestWhatAnAgentSendsIsHeldByItsProducerNoMoreThanTheGatewayHoldsAtOnce(t *testing.T) {
	loaded, err := load(environment(t, map[string]string{"SEAGULL_GATEWAY_MAX_INFLIGHT_BYTES": "64MiB"}))
	if err != nil {
		t.Fatal(err)
	}
	for stream, topic := range map[string]broker.Topic{
		"events": loaded.topology.Events, "inventory": loaded.topology.Inventory,
		"status": loaded.topology.Status, "assessments": loaded.topology.Assessments,
	} {
		carried := loaded.admitting(topic, loaded.admissionRules.Gateway)
		if carried.Topic != topic.Name || carried.MaxMessageBytes != topic.MaxMessageBytes || carried.ClientID != loaded.admissionRules.Gateway {
			t.Errorf("the %s producer is configured for %+v, not for its topic and gateway", stream, carried)
		}
		if carried.MaxBufferedBytes != 64<<20 {
			t.Errorf("the %s producer holds up to %d bytes of what agents sent, and the gateway holds %d at once", stream, carried.MaxBufferedBytes, 64<<20)
		}
	}
}
