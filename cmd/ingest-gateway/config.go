package main

import (
	"fmt"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/agentstatus"
	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/event"
	"github.com/dynasmon/Seagull-backend-v2/internal/ingest"
	"github.com/dynasmon/Seagull-backend-v2/internal/listening"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/service"
)

const (
	serviceName = "ingest-gateway"
	rateSetting = "SEAGULL_GATEWAY_RATE_PER_SECOND"

	// The refusals a gateway holds before it publishes them, one record per
	// agent: as many agents as the rate limiter tracks by default.
	refusalsEvery = time.Second
	refusalsHeld  = 10_000
)

type configuration struct {
	service service.Config

	address         string
	certificateFile string
	keyFile         string
	agentCAFile     string

	readTimeout  time.Duration
	writeTimeout time.Duration
	idleTimeout  time.Duration

	maxBodyBytes        int64
	maxInflightBytes    int64
	maxInflightRequests int
	publishTimeout      time.Duration

	ratePerSecond  float64
	rateLimited    bool
	rateBurst      int
	trackedAgents  int
	admissionRules ingest.Policy
	inventoryRules ingest.InventoryPolicy
	statusRules    ingest.StatusPolicy
	assessments    ingest.AssessmentPolicy

	brokers       []string
	topology      broker.Topology
	security      broker.Security
	startTimeout  time.Duration
	rosterRecords int
	rosterCheck   time.Duration
	rosterStale   time.Duration
	beaconEvery   time.Duration

	replacedTolerance time.Duration
}

func load(parser *config.Parser) (configuration, error) {
	loaded := configuration{
		service: service.LoadConfig(serviceName, parser),

		address:         parser.String("SEAGULL_GATEWAY_ADDRESS", "0.0.0.0:8443"),
		certificateFile: parser.RequiredFilePath("SEAGULL_GATEWAY_TLS_CERT"),
		keyFile:         parser.RequiredFilePath("SEAGULL_GATEWAY_TLS_KEY"),
		agentCAFile:     parser.RequiredFilePath("SEAGULL_GATEWAY_AGENT_CA"),

		readTimeout:  parser.Duration("SEAGULL_GATEWAY_READ_TIMEOUT", 30*time.Second, time.Second, 5*time.Minute),
		writeTimeout: parser.Duration("SEAGULL_GATEWAY_WRITE_TIMEOUT", 30*time.Second, time.Second, 5*time.Minute),
		idleTimeout:  parser.Duration("SEAGULL_GATEWAY_IDLE_TIMEOUT", 90*time.Second, time.Second, 30*time.Minute),

		maxBodyBytes: parser.Bytes("SEAGULL_GATEWAY_MAX_BODY", 8<<20, 64<<10, 64<<20),

		// The body ceiling is per request and multiplies by however many
		// connections arrive at once. A stream's producer holds no more than this
		// of what agents sent, as a batch given up at the publish budget outlives
		// the request that carried it.
		maxInflightBytes:    parser.Bytes("SEAGULL_GATEWAY_MAX_INFLIGHT_BYTES", 128<<20, 1<<20, 8<<30),
		maxInflightRequests: parser.Int("SEAGULL_GATEWAY_MAX_INFLIGHT_REQUESTS", 512, 1, 100_000),
		publishTimeout:      parser.Duration("SEAGULL_GATEWAY_PUBLISH_TIMEOUT", 10*time.Second, time.Second, time.Minute),

		rateBurst:     parser.Int("SEAGULL_GATEWAY_RATE_BURST", 400, 1, 1_000_000),
		trackedAgents: parser.Int("SEAGULL_GATEWAY_RATE_TRACKED_AGENTS", 10_000, 1, 1_000_000),

		brokers:       parser.RequiredList("SEAGULL_BACKBONE_BROKERS"),
		topology:      broker.LoadTopology(parser),
		security:      broker.LoadSecurity(parser, serviceName),
		startTimeout:  parser.Duration("SEAGULL_GATEWAY_START_TIMEOUT", 30*time.Second, time.Second, 5*time.Minute),
		rosterRecords: parser.Int("SEAGULL_GATEWAY_ROSTER_RECORDS", 500, 1, 100_000),
		rosterCheck:   parser.Duration("SEAGULL_GATEWAY_ROSTER_CHECK_INTERVAL", 5*time.Second, time.Second, time.Minute),
		rosterStale:   parser.Duration("SEAGULL_GATEWAY_ROSTER_STALE_AFTER", 30*time.Second, 2*time.Second, 10*time.Minute),
		beaconEvery:   parser.Duration("SEAGULL_GATEWAY_BEACON_INTERVAL", 5*time.Second, listening.MinEvery, listening.MaxEvery),

		replacedTolerance: parser.Duration("SEAGULL_GATEWAY_REPLACED_CERTIFICATE_TOLERANCE", time.Minute, 5*time.Second, 10*time.Minute),
	}

	rate, limited := parser.Limit(rateSetting, 200, 1, 1_000_000)
	loaded.ratePerSecond, loaded.rateLimited = float64(rate), limited
	gateway := parser.String("SEAGULL_GATEWAY_ID", serviceName)
	loaded.admissionRules = ingest.Policy{
		Gateway:           gateway,
		MaxEventsPerBatch: parser.Int("SEAGULL_GATEWAY_MAX_EVENTS_PER_BATCH", 1_000, 1, 100_000),
		Event: event.Policy{
			MaxClockSkew: parser.Duration("SEAGULL_EVENT_MAX_CLOCK_SKEW", 5*time.Minute, time.Second, time.Hour),
			MaxAge:       parser.Duration("SEAGULL_EVENT_MAX_AGE", 168*time.Hour, time.Minute, 8760*time.Hour),
		},
	}

	// An asset that was offline for a fortnight sends what it saw while it was,
	// so how old a scan may be is asked separately from how old an event may be.
	loaded.inventoryRules = ingest.InventoryPolicy{
		Gateway:            gateway,
		MaxRecordsPerBatch: parser.Int("SEAGULL_GATEWAY_MAX_RECORDS_PER_BATCH", 64, 1, 10_000),
		Record: event.Policy{
			MaxClockSkew: parser.Duration("SEAGULL_INVENTORY_MAX_CLOCK_SKEW", 5*time.Minute, time.Second, time.Hour),
			MaxAge:       parser.Duration("SEAGULL_INVENTORY_MAX_AGE", 720*time.Hour, time.Minute, 8760*time.Hour),
		},
	}

	loaded.statusRules = ingest.StatusPolicy{
		Gateway:            gateway,
		MaxReportsPerBatch: parser.Int("SEAGULL_GATEWAY_MAX_REPORTS_PER_BATCH", 16, 1, 16),
		Report: event.Policy{
			MaxClockSkew: parser.Duration("SEAGULL_STATUS_MAX_CLOCK_SKEW", 5*time.Minute, time.Second, time.Hour),
			MaxAge:       parser.Duration("SEAGULL_STATUS_MAX_AGE", 168*time.Hour, time.Minute, 8760*time.Hour),
		},
		Interval: parser.Duration("SEAGULL_GATEWAY_STATUS_INTERVAL", time.Minute, agentstatus.MinInterval, agentstatus.MaxInterval),
	}

	// An agent keeps every assessment that changed something until the platform
	// holds it, so one offline as long as an inventory scan may be sends what it
	// found while it was.
	loaded.assessments = ingest.AssessmentPolicy{
		Gateway:                gateway,
		MaxAssessmentsPerBatch: parser.Int("SEAGULL_GATEWAY_MAX_ASSESSMENTS_PER_BATCH", 16, 1, 16),
		Assessment: event.Policy{
			MaxClockSkew: parser.Duration("SEAGULL_ASSESSMENT_MAX_CLOCK_SKEW", 5*time.Minute, time.Second, time.Hour),
			MaxAge:       parser.Duration("SEAGULL_ASSESSMENT_MAX_AGE", 720*time.Hour, time.Minute, 8760*time.Hour),
		},
	}

	if err := parser.Err(); err != nil {
		return configuration{}, err
	}
	if loaded.rosterStale < 2*loaded.rosterCheck {
		return configuration{}, fmt.Errorf(
			"invalid configuration: SEAGULL_GATEWAY_ROSTER_STALE_AFTER is %s and must outlast two SEAGULL_GATEWAY_ROSTER_CHECK_INTERVAL of %s",
			loaded.rosterStale, loaded.rosterCheck)
	}
	if len(gateway) > event.MaxGatewayLength {
		return configuration{}, fmt.Errorf(
			"invalid configuration: SEAGULL_GATEWAY_ID is longer than the %d bytes every event it admits may record", event.MaxGatewayLength)
	}
	return loaded, nil
}

func (c configuration) admitting(topic broker.Topic, client string) broker.Config {
	return broker.Config{
		Brokers:          c.brokers,
		Topic:            topic.Name,
		MaxMessageBytes:  topic.MaxMessageBytes,
		ClientID:         client,
		Security:         c.security,
		MaxBufferedBytes: c.maxInflightBytes,
	}
}
