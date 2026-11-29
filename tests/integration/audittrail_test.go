//go:build integration

package integration_test

import (
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
)

func drafted(action auditv1.Event_Action) audit.Draft {
	return audit.Draft{
		Actor:    audit.Operator("dev-integration", ""),
		Origin:   audit.Origin{Component: control.Component},
		At:       time.Now(),
		Action:   action,
		Resource: controlv1.Resource_RESOURCE_AGENTS,
	}
}
