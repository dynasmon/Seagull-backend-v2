package auditstore

import (
	"errors"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
)

type Metrics struct {
	events      *prometheus.CounterVec
	refusals    *prometheus.CounterVec
	batches     *prometheus.CounterVec
	checkpoints prometheus.Counter
	batch       prometheus.Histogram
	write       prometheus.Histogram

	verifications *prometheus.CounterVec
	broken        prometheus.Gauge
	prunedEntries prometheus.Counter
	prunedRanges  prometheus.Counter
}

// Created once per process and handed to the writer, as the other writers do it.
// A batch retried as unordered is one the store answered out of the order it
// was asked in: a replicated store read without sequential consistency. One
// retried as diverged holds a chain the store keeps behind or apart from the
// checkpoint sealed on it.
func NewMetrics(registry *metrics.Registry) *Metrics {
	instruments := &Metrics{
		events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "auditstore",
			Name:      "events_total",
			Help:      "Audit records by what the writer did with them: chained, replayed or duplicate (already on their chain), or quarantined.",
		}, []string{"outcome"}),
		refusals: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "auditstore",
			Name:      "refusals_total",
			Help:      "Audit records the writer could not chain, by why.",
		}, []string{"reason"}),
		batches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "auditstore",
			Name:      "batches_total",
			Help:      "Batches of audit records by whether they became durable or had to be retried.",
		}, []string{"outcome"}),
		checkpoints: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "auditstore",
			Name:      "checkpoints_total",
			Help:      "Checkpoints the writer sealed, one for each chain a batch moved.",
		}),
		batch: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: metrics.Namespace,
			Subsystem: "auditstore",
			Name:      "batch_records",
			Help:      "Records carried by a batch handed to the audit writer.",
			Buckets:   []float64{1, 4, 16, 64, 256, 1024},
		}),
		write: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: metrics.Namespace,
			Subsystem: "auditstore",
			Name:      "write_duration_seconds",
			Help:      "Time spent appending a batch of audit entries to the store.",
			Buckets:   []float64{0.005, 0.025, 0.1, 0.5, 2, 10},
		}),
		verifications: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "auditstore",
			Name:      "verifications_total",
			Help:      "Audit chains the keeper verified, by verdict: intact, broken, or failed when the store could not be read.",
		}, []string{"outcome"}),
		broken: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "auditstore",
			Name:      "broken_chains",
			Help:      "Audit chains the keeper's last pass found broken. Anything above zero is evidence the trail was altered.",
		}),
		prunedEntries: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "auditstore",
			Name:      "pruned_entries_total",
			Help:      "Audit entries the keeper removed past their retention, each range sealed as pruned before it was removed.",
		}),
		prunedRanges: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "auditstore",
			Name:      "pruned_ranges_total",
			Help:      "Checkpoints the keeper sealed to prune a verified chain through a range past its retention.",
		}),
	}
	registry.MustRegister(
		instruments.events,
		instruments.refusals,
		instruments.batches,
		instruments.checkpoints,
		instruments.batch,
		instruments.write,
		instruments.verifications,
		instruments.broken,
		instruments.prunedEntries,
		instruments.prunedRanges,
	)
	return instruments
}

func (m *Metrics) observeBatch(records int) { m.batch.Observe(float64(records)) }

func (m *Metrics) wrote(elapsed time.Duration) { m.write.Observe(elapsed.Seconds()) }

func (m *Metrics) retried(err error) {
	switch {
	case errors.Is(err, errUnordered):
		m.batches.WithLabelValues("unordered").Inc()
	case errors.Is(err, errDiverged):
		m.batches.WithLabelValues("diverged").Inc()
	default:
		m.batches.WithLabelValues("retried").Inc()
	}
}

func (m *Metrics) stored(result linked, refused []Refused, sealed int) {
	m.batches.WithLabelValues("stored").Inc()
	m.checkpoints.Add(float64(sealed))
	m.events.WithLabelValues("chained").Add(float64(len(result.rows)))
	m.events.WithLabelValues("replayed").Add(float64(result.replayed))
	m.events.WithLabelValues("duplicate").Add(float64(result.duplicates))
	m.events.WithLabelValues("quarantined").Add(float64(len(refused) + len(result.misplaced)))
	for _, entry := range slices.Concat(refused, result.misplaced) {
		m.refusals.WithLabelValues(entry.Reason).Inc()
	}
}

func (m *Metrics) verified(outcome string) { m.verifications.WithLabelValues(outcome).Inc() }

func (m *Metrics) brokenChains(count int) { m.broken.Set(float64(count)) }

func (m *Metrics) pruned(entries uint64) { m.prunedEntries.Add(float64(entries)) }

func (m *Metrics) sealedPruned() { m.prunedRanges.Inc() }
