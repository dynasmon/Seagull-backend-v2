package main

import (
	"fmt"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/service"
)

const (
	serviceName = "query-api"
	rateSetting = "SEAGULL_QUERY_API_RATE_PER_SECOND"
)

type configuration struct {
	service service.Config

	address         string
	certificateFile string
	keyFile         string
	callerCAFile    string
	policyFile      string
	auditKeyFile    string

	readTimeout  time.Duration
	writeTimeout time.Duration
	idleTimeout  time.Duration
	maxBodyBytes int64

	maxInflight    int
	ratePerSecond  float64
	rateLimited    bool
	rateBurst      int
	trackedCallers int

	limits    hunt.Limits
	cursorKey config.Secret

	brokers      []string
	topology     broker.Topology
	security     broker.Security
	startTimeout time.Duration

	store clickhouse.Config
}

// The ceilings are the ones v1 arrived at operationally — thirty days of
// lookback, five hundred records to a page — kept because they were learned
// rather than because they were inherited.
func load(parser *config.Parser) (configuration, error) {
	loaded := configuration{
		service: service.LoadConfig(serviceName, parser),

		address:         parser.String("SEAGULL_QUERY_API_ADDRESS", "127.0.0.1:8444"),
		certificateFile: parser.RequiredFilePath("SEAGULL_QUERY_API_TLS_CERT"),
		keyFile:         parser.RequiredFilePath("SEAGULL_QUERY_API_TLS_KEY"),
		callerCAFile:    parser.RequiredFilePath("SEAGULL_QUERY_API_CALLER_CA"),
		policyFile:      parser.RequiredFilePath("SEAGULL_QUERY_API_POLICY"),
		auditKeyFile:    parser.RequiredFilePath("SEAGULL_QUERY_API_AUDIT_PUBLIC_KEY"),

		readTimeout:  parser.Duration("SEAGULL_QUERY_API_READ_TIMEOUT", 15*time.Second, time.Second, 5*time.Minute),
		writeTimeout: parser.Duration("SEAGULL_QUERY_API_WRITE_TIMEOUT", 60*time.Second, time.Second, 10*time.Minute),
		idleTimeout:  parser.Duration("SEAGULL_QUERY_API_IDLE_TIMEOUT", 60*time.Second, time.Second, 30*time.Minute),
		maxBodyBytes: parser.Bytes("SEAGULL_QUERY_API_MAX_BODY", 256<<10, 4<<10, 1<<20),

		maxInflight:    parser.Int("SEAGULL_QUERY_API_MAX_INFLIGHT", 32, 1, 10_000),
		rateBurst:      parser.Int("SEAGULL_QUERY_API_RATE_BURST", 20, 1, 100_000),
		trackedCallers: parser.Int("SEAGULL_QUERY_API_TRACKED_CALLERS", 4096, 1, 1_000_000),

		limits: hunt.Limits{
			Window:      parser.Duration("SEAGULL_QUERY_API_WINDOW", 720*time.Hour, time.Minute, 8760*time.Hour),
			Page:        parser.Int("SEAGULL_QUERY_API_PAGE", 50, 1, 500),
			MaxPage:     parser.Int("SEAGULL_QUERY_API_PAGE_MAX", 500, 1, 5000),
			Timeout:     parser.Duration("SEAGULL_QUERY_API_READ_BUDGET", 15*time.Second, time.Second, 5*time.Minute),
			MaxRowsRead: uint64(parser.Int("SEAGULL_QUERY_API_MAX_ROWS_READ", 50_000_000, 1_000, 10_000_000_000)),
		},
		cursorKey: parser.Secret("SEAGULL_QUERY_API_CURSOR_KEY"),

		brokers:      parser.RequiredList("SEAGULL_BACKBONE_BROKERS"),
		topology:     broker.LoadTopology(parser),
		security:     broker.LoadSecurity(parser, serviceName),
		startTimeout: parser.Duration("SEAGULL_QUERY_API_START_TIMEOUT", 30*time.Second, time.Second, 5*time.Minute),

		store: storeConfig(parser),
	}

	rate, limited := parser.Limit(rateSetting, 10, 1, 10_000)
	loaded.ratePerSecond, loaded.rateLimited = float64(rate), limited

	if err := parser.Err(); err != nil {
		return configuration{}, err
	}
	if err := loaded.coherent(); err != nil {
		return configuration{}, err
	}
	return loaded, nil
}

// A read budget the listener will not wait out is a query that is cut off after
// the store has already paid for it, so the write timeout has to outlast it.
func (c configuration) coherent() error {
	if c.limits.Page > c.limits.MaxPage {
		return fmt.Errorf(
			"invalid configuration: SEAGULL_QUERY_API_PAGE is %d and SEAGULL_QUERY_API_PAGE_MAX is %d",
			c.limits.Page, c.limits.MaxPage)
	}
	if c.writeTimeout <= c.limits.Timeout {
		return fmt.Errorf(
			"invalid configuration: SEAGULL_QUERY_API_WRITE_TIMEOUT %s does not outlast SEAGULL_QUERY_API_READ_BUDGET %s",
			c.writeTimeout, c.limits.Timeout)
	}
	if !c.cursorKey.Empty() && len(c.cursorKey.Reveal()) < 32 {
		return fmt.Errorf("invalid configuration: SEAGULL_QUERY_API_CURSOR_KEY is shorter than 32 bytes")
	}
	return nil
}

// Its own configuration, pointing at the same server as the writers' by default.
// The account it connects with should be able to read and nothing else: this
// process answers questions and never changes the evidence it answers from.
func storeConfig(parser *config.Parser) clickhouse.Config {
	return clickhouse.LoadConfig("SEAGULL_QUERY_STORE", parser, serviceName)
}
