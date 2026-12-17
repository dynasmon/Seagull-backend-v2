//go:build chaos

package chaos_test

import (
	"maps"
	"testing"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

const tenant = "chaos"

// A scenario of the detection path reads and writes topics named for it,
// declared by the platform's own migrator, so a group's position, a read back
// and a lag are that scenario's alone however the scenarios before it ended.
// They are deleted when it ends: a broker holds as many partitions as its file
// descriptors allow, and every scenario would otherwise keep ten of them.
func (i *installation) scenarioBackbone(t *testing.T, scenario string) (map[string]string, broker.Topology) {
	t.Helper()
	settings := i.BackboneOfItsOwn(t, scenario, map[string]string{
		"SEAGULL_BACKBONE_EVENTS_TOPIC":     "events",
		"SEAGULL_BACKBONE_DETECTIONS_TOPIC": "detections",
	})
	topology, err := harness.TopologyOf(settings)
	if err != nil {
		t.Fatalf("declare the topics of %s: %v", scenario, err)
	}
	return settings, topology
}

// The backbone a process reaches through the suite's link: the broker
// advertises the link's address on its linked listener, so every connection the
// process opens crosses the link, the ones metadata sends it to as well.
func (i *installation) linkedBackbone(t *testing.T, settings map[string]string) (*link, map[string]string) {
	t.Helper()
	crossing := startLink(t, i.linked, i.listener)
	linked := maps.Clone(settings)
	linked["SEAGULL_BACKBONE_BROKERS"] = i.linked
	return crossing, linked
}
