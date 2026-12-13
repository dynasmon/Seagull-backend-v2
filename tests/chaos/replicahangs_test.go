//go:build chaos

package chaos_test

import (
	"testing"
	"time"
)

// A batch the hang caught is held until its produce request's deadline, the
// produce timeout and request overhead franz-go defaults to and the gateway
// keeps, by when the client has learned which brokers lead instead; a batch
// answered 503 meanwhile is sent again within the longest retry and answered
// within a budget.
const (
	produceRequestTimeout  = 10 * time.Second
	requestTimeoutOverhead = 10 * time.Second
	hungFailover           = produceRequestTimeout + requestTimeoutOverhead + longestRetry + publishBudget + answerMargin
)

// A hung broker keeps every connection open and answers nothing, so a client
// learns it is gone only when a request's deadline passes, while the other two
// lead what it led and answer every readiness check.
func TestEveryAcknowledgedEventSurvivesEachOfThreeBrokersHangingInTurnUnderLoad(t *testing.T) {
	cluster := need(t).onReplicas(t, "rht")
	path, _ := startEventPathOn(t, cluster, "rht", unlinked)

	for n, replica := range replicas {
		cluster.compose(t, "pause", replica)
		cluster.heal(t, "unpause", replica)
		paused := time.Now()
		for range 2 {
			path.fleet.awaitEachAnswered(t, acknowledged, hungFailover)
		}
		t.Logf("with %s hung, every agent was acknowledged twice within %s", replica, time.Since(paused).Round(time.Millisecond))
		time.Sleep(time.Until(paused.Add(hungOutage)))
		path.fleet.awaitProgress(t, steadyEvents, time.Minute)
		cluster.compose(t, "unpause", replica)
		resumed := time.Now()
		cluster.awaitWhole(t, replicas[(n+1)%len(replicas)], wholeBound)
		t.Logf("%s answered again and the cluster was whole within %s", replica, time.Since(resumed).Round(time.Millisecond))
	}

	path.account(t)
	t.Logf("the fleet was answered %v", path.fleet.answers())
	path.refusalsWereSaid(t)
	steady(t, path.gateway, path.writer)
	heldAsProduction(t, path.gateway, path.writer)
}
