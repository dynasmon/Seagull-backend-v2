package ingest_test

import (
	"testing"

	"github.com/dynasmon/Seagull-backend-v2/internal/ingest"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
)

// The acknowledgement objective divides the batches published within a second
// by the batches counted accepted or unavailable. A series born at its first
// increment hides that increment from rate(), while the unlabelled histogram
// beside it counts from zero, so the objective would read more batches on time
// than were tried.
func TestEveryBatchOutcomeIsExportedAtZeroBeforeTheFirstBatch(t *testing.T) {
	registry := metrics.New("test")
	ingest.NewMetrics(registry)

	for _, outcome := range []string{"accepted", "rejected", "unavailable"} {
		if got := counted(t, registry, `seagull_ingest_batches_total{outcome="`+outcome+`"}`); got != 0 {
			t.Errorf("a gateway that took no batch counts %.0f %s", got, outcome)
		}
	}
}
