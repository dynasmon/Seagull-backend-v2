package broker

import (
	"testing"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
)

func TestAnAuditRecordIsKeyedByItsChainAndThePlatformsIsAKeyOfItsOwn(t *testing.T) {
	tenant := auditRecord("security.audit", audit.Record{EventID: "a1", Chain: "tenant-a", Event: []byte{1}})
	if string(tenant.Key) != "tenant-a" || string(tenant.Value) != "\x01" || tenant.Topic != "security.audit" {
		t.Fatalf("a tenant's record went out as %q on %s", tenant.Key, tenant.Topic)
	}
	platform := auditRecord("security.audit", audit.Record{EventID: "b2", Event: []byte{2}})
	if platform.Key == nil || len(platform.Key) != 0 {
		t.Fatalf("the platform's chain went out keyed %#v, which spreads it across partitions", platform.Key)
	}
	for _, header := range platform.Headers {
		if header.Key == "schema" && string(header.Value) != "seagull.audit.v1.Event" {
			t.Fatalf("the record names its schema %q", header.Value)
		}
	}
}
