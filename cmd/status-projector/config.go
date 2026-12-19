package main

import (
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/service"
)

const serviceName = "status-projector"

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

	store clickhouse.Config
}

// A report is a few kilobytes and a fleet sends one per agent every interval,
// so a batch is counted generously in reports.
func load(parser *config.Parser) (configuration, error) {
	loaded := configuration{
		service: service.LoadConfig(serviceName, parser),

		brokers:  parser.RequiredList("SEAGULL_BACKBONE_BROKERS"),
		topology: broker.LoadTopology(parser),
		security: broker.LoadSecurity(parser, serviceName),

		batchRecords:  parser.Int("SEAGULL_STATUS_PROJECTOR_BATCH_RECORDS", 512, 1, 10_000),
		fetchMaxWait:  parser.Duration("SEAGULL_STATUS_PROJECTOR_FETCH_MAX_WAIT", time.Second, 10*time.Millisecond, time.Minute),
		fetchMinBytes: parser.Int("SEAGULL_STATUS_PROJECTOR_FETCH_MIN_BYTES", 1<<20, 1, broker.FetchCeiling),
		retryDelay:    parser.Duration("SEAGULL_STATUS_PROJECTOR_RETRY_DELAY", time.Second, 100*time.Millisecond, time.Minute),
		maxRetryDelay: parser.Duration("SEAGULL_STATUS_PROJECTOR_RETRY_DELAY_MAX", 30*time.Second, time.Second, 10*time.Minute),

		store: clickhouse.LoadConfig("SEAGULL_STATUS_STORE", parser, serviceName),
	}

	return loaded, parser.Err()
}
