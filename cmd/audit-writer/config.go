package main

import (
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/service"
)

const (
	serviceName = "audit-writer"
	day         = 24 * time.Hour
)

type configuration struct {
	service service.Config

	brokers  []string
	topology broker.Topology
	security broker.Security

	batchRecords  int
	fetchMaxWait  time.Duration
	fetchMinBytes int
	retryDelay    time.Duration
	maxRetryDelay time.Duration

	signingKeyFile string

	retention      time.Duration
	verifyInterval time.Duration

	store clickhouse.Config
}

// An audit event is a few hundred bytes, and a batch costs three reads of the
// store before its two inserts, so a batch is small and the fetch waits for
// more. The trail is kept 400 days unless an installation says otherwise, and
// never less than the 30 days the audit topic holds by default.
func load(parser *config.Parser) (configuration, error) {
	loaded := configuration{
		service: service.LoadConfig(serviceName, parser),

		brokers:  parser.RequiredList("SEAGULL_BACKBONE_BROKERS"),
		topology: broker.LoadTopology(parser),
		security: broker.LoadSecurity(parser, serviceName),

		batchRecords:  parser.Int("SEAGULL_AUDIT_WRITER_BATCH_RECORDS", 256, 1, 10_000),
		fetchMaxWait:  parser.Duration("SEAGULL_AUDIT_WRITER_FETCH_MAX_WAIT", time.Second, 10*time.Millisecond, time.Minute),
		fetchMinBytes: parser.Int("SEAGULL_AUDIT_WRITER_FETCH_MIN_BYTES", 1<<20, 1, broker.FetchCeiling),
		retryDelay:    parser.Duration("SEAGULL_AUDIT_WRITER_RETRY_DELAY", time.Second, 100*time.Millisecond, time.Minute),
		maxRetryDelay: parser.Duration("SEAGULL_AUDIT_WRITER_RETRY_DELAY_MAX", 30*time.Second, time.Second, 10*time.Minute),

		signingKeyFile: parser.RequiredFilePath("SEAGULL_AUDIT_WRITER_SIGNING_KEY"),

		retention:      parser.Duration("SEAGULL_AUDIT_WRITER_RETENTION", 400*day, 30*day, 100*365*day),
		verifyInterval: parser.Duration("SEAGULL_AUDIT_WRITER_VERIFY_INTERVAL", day, time.Minute, 7*day),

		store: clickhouse.LoadConfig("SEAGULL_AUDIT_STORE", parser, serviceName),
	}

	return loaded, parser.Err()
}
