//go:build chaos

package chaos_test

import (
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
)

// Longer than the 45 s a reader's group session lasts without a heartbeat, so
// its group gives its partitions to another member while it is frozen.
const pastSession = time.Minute

func TestAWriterFrozenPastItsSessionBetweenItsWriteAndItsCommitKeepsRunningAndStoresEveryEventOnce(t *testing.T) {
	path := startEventPath(t, "wfs")
	inspect := path.Inspector(t)
	admin := kadm.NewClient(path.Client(t))

	caught := path.freezeBetweenWriteAndCommit(t, inspect, admin, 3*time.Minute)
	time.Sleep(pastSession)
	path.writer.Thaw()
	t.Logf("%s, then kept frozen %s", caught, pastSession)

	path.awaitCommittedPast(t, admin, caught, 3*time.Minute)
	path.fleet.awaitProgress(t, steadyEvents, time.Minute)
	path.account(t)

	if starts, exits := path.writer.Runs(); starts != 1 {
		t.Errorf("the event writer frozen past its session between its write and its commit was started %d times: %v", starts, exits)
	}
	lost := path.writer.Metric(t, "seagull_backbone_batches_lost_total", map[string]string{"reason": "unknown_member_id"})
	if lost < 1 {
		t.Errorf("seagull_backbone_batches_lost_total{reason=\"unknown_member_id\"} is %v after the group refused the frozen writer's commit", lost)
	}
	if said := path.writer.Book.Events("batch_lost"); len(said) != int(lost) {
		t.Errorf("batch_lost was logged %d times for %v batches counted lost", len(said), lost)
	}
	if refused := path.writer.Metric(t, "seagull_backbone_commit_errors_total", nil); refused != 0 {
		t.Errorf("seagull_backbone_commit_errors_total is %v, and the only commit refused was the lost session's", refused)
	}
	if handed := path.writer.Metric(t, "seagull_backbone_partitions_moved_total", map[string]string{"movement": "lost"}); handed < 1 {
		t.Errorf("seagull_backbone_partitions_moved_total{movement=\"lost\"} is %v, so the client never ended the session it lost before it rejoined", handed)
	}
}
