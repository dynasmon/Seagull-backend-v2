package hunt

import (
	"context"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
)

// Where the read plane records what it was asked. It owns no relational store,
// so the record goes to the audit topic itself and an answer leaves only once
// the backbone holds it.
type Trail interface {
	Publish(ctx context.Context, records ...audit.Record) error
}
