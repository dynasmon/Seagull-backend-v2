//go:build chaos

package chaos_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A batch the kill caught is answered at the budget at the latest and sent again
// within the longest retry, by when the cluster has moved what the dead broker
// led; the batch sent again is answered within a budget.
const (
	brokerDown = shortOutage
	failover   = publishBudget + longestRetry + publishBudget + answerMargin
	wholeBound = 2 * time.Minute
)

var replicas = []string{"redpanda-replica-0", "redpanda-replica-1", "redpanda-replica-2"}

// Each broker leads some partitions, one is the controller and one coordinates
// the writer's group, so killing each in turn kills each of those under load.
// Every agent is acknowledged twice while a broker is dead: the first answer
// may be for a batch the dead broker took, the second cannot.
func TestEveryAcknowledgedEventSurvivesEachOfThreeBrokersKilledInTurnUnderLoad(t *testing.T) {
	cluster := need(t).onReplicas(t, "rkt")
	path, _ := startEventPathOn(t, cluster, "rkt", unlinked)

	for n, replica := range replicas {
		cluster.compose(t, "kill", replica)
		killed := time.Now()
		for range 2 {
			path.fleet.awaitEachAnswered(t, acknowledged, failover)
		}
		t.Logf("with %s killed, every agent was acknowledged twice within %s", replica, time.Since(killed).Round(time.Millisecond))
		time.Sleep(brokerDown)
		path.fleet.awaitProgress(t, steadyEvents, time.Minute)
		cluster.compose(t, "start", replica)
		started := time.Now()
		cluster.awaitWhole(t, replicas[(n+1)%len(replicas)], wholeBound)
		t.Logf("%s started again and the cluster was whole within %s", replica, time.Since(started).Round(time.Millisecond))
	}

	path.account(t)
	t.Logf("the fleet was answered %v", path.fleet.answers())
	path.refusalsWereSaid(t)
	steady(t, path.gateway, path.writer)
	heldAsProduction(t, path.gateway, path.writer)
}

func heldAsProduction(t *testing.T, components ...*process) {
	t.Helper()
	for _, component := range components {
		if denied := component.metric(t, "seagull_backbone_denials_total", nil); denied != 0 {
			t.Errorf("%s counted %v refusals from a backbone that grants it all it asks", component.name, denied)
		}
		if held := component.metric(t, "seagull_backbone_acknowledging_replicas", nil); held != 2 {
			t.Errorf("%s says %v replicas hold a record once it is acknowledged, want 2", component.name, held)
		}
		if !component.book.sequence("backbone_durability", inProduction) {
			t.Errorf("%s did not log that its backbone runs production durability, acknowledged by 2", component.name)
		}
	}
}

func inProduction(entry map[string]any) bool {
	return entry["durability"] == "production" && entry["acknowledged_by"] == float64(2)
}

// Three brokers of their own, each minting its own authority, which the suite
// bundles: every process the scenario starts reaches them over TLS as its own
// principal, given a password the platform's migrator turns into its credential.
func (i *installation) onReplicas(t *testing.T, scenario string) *installation {
	t.Helper()
	material := t.TempDir()
	cluster := *i
	cluster.brokers = i.replicated
	cluster.secured = &securedBackbone{
		authority:  filepath.Join(material, "authority.pem"),
		principals: filepath.Join(material, "backbone-principals"),
	}
	topics, err := cluster.declared()
	if err != nil {
		t.Fatal(err)
	}
	cluster.topics = topics

	components := []string{migrator}
	for _, grant := range topics.Grants() {
		components = append(components, string(grant.Component))
	}
	if err := os.Mkdir(cluster.secured.principals, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, component := range components {
		password := make([]byte, 32)
		if _, err := rand.Read(password); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cluster.secured.principals, component), []byte(hex.EncodeToString(password)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	superuser, err := cluster.secured.password(migrator)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("SEAGULL_CHAOS_REPLICATED_PASSWORD", superuser)
	t.Cleanup(func() { _, _ = i.composeOutput(append([]string{"rm", "--stop", "--force", "-v"}, replicas...)...) })
	i.compose(t, append([]string{"up", "--detach", "--wait"}, replicas...)...)

	var authorities []byte
	for _, replica := range replicas {
		said, err := i.composeOutput("exec", "-T", replica, "cat", "/tmp/tls/authority.pem")
		if err != nil {
			t.Fatalf("read the authority of %s: %v\n%s", replica, err, said)
		}
		block, _ := pem.Decode(said)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("%s holds no authority: %s", replica, said)
		}
		authorities = append(authorities, pem.EncodeToMemory(block)...)
	}
	if err := os.WriteFile(cluster.secured.authority, authorities, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := cluster.prepareBackbone(replicas[0], fmt.Sprintf("chaos.%s.%s.backbone-migrator", i.run, scenario)); err != nil {
		t.Fatal(err)
	}
	return &cluster
}

// Redpanda keeps a dead broker among a partition's replicas in sync, so the
// cluster is whole when its own health overview, asked of a broker that stayed
// up, says no broker is down and no partition is short of a replica.
func (i *installation) awaitWhole(t *testing.T, asked string, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var said []byte
	whole := awaitCondition(ctx, time.Second, func() bool {
		var err error
		said, err = i.composeOutput("exec", "-T", asked, "curl", "-s", "-m", "2", "localhost:9644/v1/cluster/health_overview")
		var health struct {
			Healthy bool `json:"is_healthy"`
		}
		return err == nil && json.Unmarshal(said, &health) == nil && health.Healthy
	})
	if !whole {
		t.Fatalf("the cluster was not whole %s after the broker started again: %s", within, said)
	}
}
