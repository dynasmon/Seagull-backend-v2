package broker

import (
	"strings"
	"testing"
	"unicode/utf8"

	platformmetrics "github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
)

func TestAQuarantineReasonTravelsWithinTheRoomBesideTheRecord(t *testing.T) {
	long := strings.Repeat("é", 64<<10)

	held := bounded(long)
	if len(held) > 4<<10 {
		t.Errorf("a reason of %d bytes travels as %d", len(long), len(held))
	}
	if !utf8.ValidString(held) || !strings.HasPrefix(long, held) || held == "" {
		t.Errorf("a long reason was cut into %q rather than at a character boundary", held[max(0, len(held)-8):])
	}

	short := "items[3].package.name is longer than 256 bytes"
	if bounded(short) != short {
		t.Errorf("a short reason travels as %q", bounded(short))
	}
}

func TestAQuarantineIsRefusedWithoutTheTopicItsRecordsWereReadFrom(t *testing.T) {
	quarantine, err := NewQuarantine(quarantineConfig(), "", NewConsumerMetrics(platformmetrics.New("test")))
	if err == nil {
		quarantine.Close()
		t.Fatal("a quarantine that cannot say where its records came from was built")
	}
}

func TestAQuarantineIsRefusedWithoutTheMetricsOfTheReaderItServes(t *testing.T) {
	quarantine, err := NewQuarantine(quarantineConfig(), "security.events.raw", nil)
	if err == nil {
		quarantine.Close()
		t.Fatal("a quarantine that counts nothing was built")
	}
}

func TestAQuarantineCountsFromZeroByTheTopicItsRecordsWereReadFrom(t *testing.T) {
	registry := platformmetrics.New("test")
	quarantine, err := NewQuarantine(quarantineConfig(), "security.events.raw", NewConsumerMetrics(registry))
	if err != nil {
		t.Fatalf("build the quarantine: %v", err)
	}
	defer quarantine.Close()

	if got := metricValue(t, registry, `seagull_backbone_records_quarantined_total{topic="security.events.raw"}`); got != 0 {
		t.Fatalf("a quarantine that took nothing counts %.0f records", got)
	}
}

func quarantineConfig() Config {
	return Config{Brokers: []string{"127.0.0.1:1"}, Topic: "security.events.quarantine", MaxMessageBytes: 1 << 20, ClientID: "test"}
}
