package broker

import (
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
)

const (
	lostUnknownMember = "unknown_member_id"
	lostGeneration    = "illegal_generation"
)

func label(partition int32) string { return strconv.FormatInt(int64(partition), 10) }

type ConsumerMetrics struct {
	records      *prometheus.CounterVec
	quarantines  *prometheus.CounterVec
	delays       *prometheus.HistogramVec
	fetches      *prometheus.CounterVec
	commits      prometheus.Counter
	lost         *prometheus.CounterVec
	lagRefreshes *prometheus.CounterVec
	lag          *prometheus.GaugeVec
	age          *prometheus.GaugeVec
	rebuilds     *prometheus.CounterVec
	replayed     *prometheus.CounterVec
	incomplete   *prometheus.CounterVec
	movements    *prometheus.CounterVec
	held         *prometheus.GaugeVec
	mu           sync.Mutex
	positions    map[lagPartition]lagPosition
}

type lagPartition struct {
	topic     string
	partition int32
}

type lagPosition struct {
	next int64
	end  int64
	held time.Time
}

// Keep labels bounded to topic and partition.
func NewConsumerMetrics(registry *metrics.Registry) *ConsumerMetrics {
	instruments := &ConsumerMetrics{
		records: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "records_fetched_total",
			Help:      "Records fetched from the backbone.",
		}, []string{"topic"}),
		quarantines: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "records_quarantined_total",
			Help:      "Records this reader could not process and the quarantine took, by the topic they were read from.",
		}, []string{"topic"}),
		delays: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "record_delay_seconds",
			Help:      "Time from a record's publication to this reader committing what it did with it, by topic; records read back to rebuild state are not timed.",
			Buckets:   []float64{0.1, 0.5, 1, 5, 30, 120, 600, 3600},
		}, []string{"topic"}),
		fetches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "fetch_errors_total",
			Help:      "Failed fetches, by topic and partition.",
		}, []string{"topic", "partition"}),
		commits: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "commit_errors_total",
			Help:      "Refused attempts to advance the group position.",
		}),
		lost: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "batches_lost_total",
			Help:      "Batches this reader made durable whose commit its group refused, because the group no longer knew its session or had moved past its generation; only a member the group says holds their partitions moves its position past them.",
		}, []string{"reason"}),
		lagRefreshes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "consumer_lag_refresh_errors_total",
			Help:      "Failed attempts to refresh partition end offsets.",
		}, []string{"topic"}),
		lag: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "consumer_lag_records",
			Help:      "Records between the committed processing position and the end of the partition.",
		}, []string{"topic", "partition"}),
		age: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "consumer_lag_seconds",
			Help:      "Age of the oldest record this reader fetched and has not committed, by topic and partition; zero once it reached the end of the partition.",
		}, []string{"topic", "partition"}),
		rebuilds: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "state_rebuild_partitions_total",
			Help:      "Partitions read back from an earlier position so what a rule remembers could be rebuilt.",
		}, []string{"topic"}),
		replayed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "state_rebuild_records_total",
			Help:      "Records a rebuild put back in front of the reader.",
		}, []string{"topic"}),
		incomplete: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "state_rebuild_incomplete_total",
			Help:      "Partitions whose rebuild could not reach the start of their window, because the topic no longer holds it.",
		}, []string{"topic", "partition"}),
		movements: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "partitions_moved_total",
			Help:      "Partitions this reader took from its group or gave back to it.",
		}, []string{"topic", "movement"}),
		held: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "backbone",
			Name:      "partitions_held",
			Help:      "Partitions of the topic this reader is currently assigned.",
		}, []string{"topic"}),
		positions: make(map[lagPartition]lagPosition),
	}
	registry.MustRegister(
		instruments.records,
		instruments.quarantines,
		instruments.delays,
		instruments.fetches,
		instruments.commits,
		instruments.lost,
		instruments.lagRefreshes,
		instruments.lag,
		instruments.age,
		instruments.rebuilds,
		instruments.replayed,
		instruments.incomplete,
		instruments.movements,
		instruments.held,
	)
	for _, reason := range []string{lostUnknownMember, lostGeneration} {
		instruments.lost.WithLabelValues(reason)
	}
	return instruments
}

func (m *ConsumerMetrics) observe(partition kgo.FetchTopicPartition, committed int64) {
	count := len(partition.Records)
	if count > 0 {
		m.records.WithLabelValues(partition.Topic).Add(float64(count))
	}

	next := committed
	if next < 0 {
		next = partition.HighWatermark
		if count > 0 {
			next = partition.Records[0].Offset
		}
	}
	var oldest time.Time
	for _, record := range partition.Records {
		if record.Offset >= next {
			oldest = record.Timestamp
			break
		}
	}
	m.track(partition.Topic, partition.Partition, next, partition.HighWatermark, oldest)
}

func (m *ConsumerMetrics) committed(fetches kgo.Fetches, now time.Time) {
	fetches.EachPartition(func(partition kgo.FetchTopicPartition) {
		if len(partition.Records) > 0 {
			m.advance(partition, now)
		}
	})
}

func (m *ConsumerMetrics) track(topic string, partition int32, next, end int64, oldest time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := lagPartition{topic: topic, partition: partition}
	position, exists := m.positions[key]
	if !exists {
		position.next = next
	}
	position.end = end
	if position.held.IsZero() {
		position.held = oldest
	}
	m.positions[key] = position
	m.publishLocked(key, position)
}

func (m *ConsumerMetrics) advance(partition kgo.FetchTopicPartition, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := lagPartition{topic: partition.Topic, partition: partition.Partition}
	next := partition.Records[len(partition.Records)-1].Offset + 1
	position, exists := m.positions[key]
	delay := m.delays.WithLabelValues(partition.Topic)
	for _, record := range partition.Records {
		if !exists || record.Offset >= position.next {
			delay.Observe(max(now.Sub(record.Timestamp).Seconds(), 0))
		}
	}
	if !exists {
		position = lagPosition{next: next, end: next}
	} else if next > position.next {
		position.next = next
	}
	position.held = time.Time{}
	m.positions[key] = position
	m.publishLocked(key, position)
}

func (m *ConsumerMetrics) refresh(topic string, partition int32, end int64) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := lagPartition{topic: topic, partition: partition}
	position, exists := m.positions[key]
	if !exists {
		return
	}
	position.end = end
	m.positions[key] = position
	m.publishLocked(key, position)
}

// Set at every lag refresh rather than at the poll, so a reader holding a batch
// it cannot make durable shows its wait growing. Between a commit and the next
// batch it keeps the age it had: only the end of the partition says the reader
// caught up, and a zero there would reset every alert waiting on it.
func (m *ConsumerMetrics) aged(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, position := range m.positions {
		switch {
		case !position.held.IsZero():
			m.age.WithLabelValues(key.topic, label(key.partition)).Set(max(now.Sub(position.held).Seconds(), 0))
		case position.end <= position.next:
			m.age.WithLabelValues(key.topic, label(key.partition)).Set(0)
		}
	}
}

func (m *ConsumerMetrics) tracks(topic string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range m.positions {
		if key.topic == topic {
			return true
		}
	}
	return false
}

func (m *ConsumerMetrics) publishLocked(key lagPartition, position lagPosition) {
	lag := max(position.end-position.next, 0)
	m.lag.WithLabelValues(key.topic, label(key.partition)).Set(float64(lag))
}

func (m *ConsumerMetrics) reading(topic string) {
	m.records.WithLabelValues(topic)
	m.delays.WithLabelValues(topic)
	m.held.WithLabelValues(topic).Set(0)
}

func (m *ConsumerMetrics) quarantining(topic string) { m.quarantines.WithLabelValues(topic) }

func (m *ConsumerMetrics) quarantined(topic string, records int) {
	m.quarantines.WithLabelValues(topic).Add(float64(records))
}

func (m *ConsumerMetrics) fetchFailed(topic string, partition int32) {
	m.fetches.WithLabelValues(topic, label(partition)).Inc()
}

func (m *ConsumerMetrics) commitFailed() { m.commits.Inc() }

func (m *ConsumerMetrics) lostBatch(reason string) { m.lost.WithLabelValues(reason).Inc() }

func (m *ConsumerMetrics) rebuilt(topic string, records int64) {
	m.rebuilds.WithLabelValues(topic).Inc()
	m.replayed.WithLabelValues(topic).Add(float64(records))
}

func (m *ConsumerMetrics) cut(topic string, partition int32) {
	m.incomplete.WithLabelValues(topic, label(partition)).Inc()
}

func (m *ConsumerMetrics) moved(topic, movement string, partitions int) {
	m.movements.WithLabelValues(topic, movement).Add(float64(partitions))
}

func (m *ConsumerMetrics) holding(topic string, partitions int) {
	m.held.WithLabelValues(topic).Set(float64(partitions))
}

func (m *ConsumerMetrics) lagRefreshFailed(topic string) {
	m.lagRefreshes.WithLabelValues(topic).Inc()
}

// Remove revoked partitions rather than exposing stale ownership.
func (m *ConsumerMetrics) forget(revoked map[string][]int32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for topic, partitions := range revoked {
		for _, partition := range partitions {
			delete(m.positions, lagPartition{topic: topic, partition: partition})
			m.lag.DeleteLabelValues(topic, label(partition))
			m.age.DeleteLabelValues(topic, label(partition))
		}
	}
}
