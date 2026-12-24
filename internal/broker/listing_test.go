package broker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
)

// The three ways franz-go leaves a partition between two leaders unanswered: the
// broker it asked no longer leads it, the metadata names no leader for it, and
// the leader the metadata names is gone.
func leaderless(t *testing.T) map[string]func() (kadm.ListedOffsets, error) {
	t.Helper()
	gone := unreachedBroker(t)
	return map[string]func() (kadm.ListedOffsets, error){
		"the broker asked no longer leads it": func() (kadm.ListedOffsets, error) {
			return kadm.ListedOffsets{stream: {
				0: {Topic: stream, Partition: 0, Offset: 7},
				1: {Topic: stream, Partition: 1, Offset: -1, Err: kerr.NotLeaderForPartition},
			}}, nil
		},
		"no broker leads it": func() (kadm.ListedOffsets, error) {
			return listed(map[int32]int64{0: 7}), &kadm.ShardErrors{Name: "ListOffsets", Errs: []kadm.ShardError{{Err: kerr.LeaderNotAvailable}}}
		},
		"the broker that led it is gone": func() (kadm.ListedOffsets, error) {
			return listed(map[int32]int64{0: 7}), &kadm.ShardErrors{Name: "ListOffsets", Errs: []kadm.ShardError{{Err: gone}}}
		},
	}
}

func TestAPartitionBetweenTwoLeadersIsAskedAboutAgain(t *testing.T) {
	for how, unanswered := range leaderless(t) {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				asked := 0
				answer, err := listAgain(t.Context(), func(context.Context) (kadm.ListedOffsets, error) {
					asked++
					if asked < 4 {
						return unanswered()
					}
					return listed(map[int32]int64{0: 7, 1: 9}), nil
				}, unansweredBudget, unansweredPause)
				if err != nil {
					t.Fatalf("a partition without a leader for three answers was given up: %v", err)
				}
				if offset, found := answer.Lookup(stream, 1); !found || offset.Offset != 9 {
					t.Errorf("partition 1 was answered for with %+v, want offset 9", offset)
				}
			})
		})
	}
}

func TestAPartitionNobodyAnswersForIsGivenUpWithinTheBudget(t *testing.T) {
	for how, unanswered := range leaderless(t) {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				began := time.Now()
				_, err := listAgain(t.Context(), func(context.Context) (kadm.ListedOffsets, error) { return unanswered() }, unansweredBudget, unansweredPause)
				if err == nil {
					t.Fatal("a partition nobody ever answered for was taken for an answer")
				}
				if took := time.Since(began); took < unansweredBudget-2*unansweredPause || took > unansweredBudget {
					t.Errorf("it was given up after %s, want it asked about for the whole of %s and no longer", took, unansweredBudget)
				}
			})
		})
	}
}

func TestARefusedListingIsNotAskedAgain(t *testing.T) {
	for how, refused := range map[string]func() (kadm.ListedOffsets, error){
		"by the partition's own answer": func() (kadm.ListedOffsets, error) {
			return kadm.ListedOffsets{stream: {3: {Topic: stream, Partition: 3, Offset: -1, Err: kerr.TopicAuthorizationFailed}}}, nil
		},
		"as a whole": func() (kadm.ListedOffsets, error) {
			return nil, &kadm.AuthError{Err: kerr.TopicAuthorizationFailed}
		},
	} {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				asked := 0
				_, err := listAgain(t.Context(), func(context.Context) (kadm.ListedOffsets, error) {
					asked++
					return refused()
				}, unansweredBudget, unansweredPause)
				if !errors.Is(err, kerr.TopicAuthorizationFailed) {
					t.Fatalf("a refused listing ended with %v, want the refusal", err)
				}
				if asked != 1 {
					t.Errorf("a refused listing was asked %d times, want once", asked)
				}
			})
		})
	}
}

func TestAListingIsAskedNoLongerThanWhoeverAskedWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		began := time.Now()
		_, err := listAgain(ctx, func(context.Context) (kadm.ListedOffsets, error) {
			return kadm.ListedOffsets{stream: {1: {Topic: stream, Partition: 1, Offset: -1, Err: kerr.NotLeaderForPartition}}}, nil
		}, unansweredBudget, unansweredPause)
		if took := time.Since(began); took > time.Second {
			t.Errorf("a listing whose asker waits a second was asked for %s", took)
		}
		if !errors.Is(err, kerr.NotLeaderForPartition) || !strings.Contains(err.Error(), "partition 1 of "+stream) {
			t.Errorf("a listing cut short ended with %v, want what was left unanswered and why", err)
		}
	})
}
