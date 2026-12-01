package main

import (
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/log"
)

const (
	serviceName = "store-migrator"

	// The store's administrator, which the deployment bootstraps and only this
	// command reaches it as: it applies the schema and makes every component's
	// user.
	administrator = "seagull"
)

type configuration struct {
	logLevel   string
	logFormat  string
	wait       time.Duration
	store      clickhouse.Config
	principals string
}

// Applies a schema and every component's grant and exits, so it takes none of
// the settings that describe a long-running service.
func load(parser *config.Parser) (configuration, error) {
	loaded := configuration{
		logLevel:   parser.Enum("SEAGULL_LOG_LEVEL", "info", "debug", "info", "warn", "error"),
		logFormat:  parser.Enum("SEAGULL_LOG_FORMAT", log.FormatJSON, log.FormatJSON, log.FormatText),
		wait:       parser.Duration("SEAGULL_MIGRATOR_WAIT", time.Minute, 0, time.Hour),
		store:      clickhouse.LoadConfig("SEAGULL_EVENT_STORE", parser, administrator),
		principals: parser.RequiredFilePath("SEAGULL_STORE_PRINCIPALS_DIR"),
	}

	return loaded, parser.Err()
}
