//go:build images

package images_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

// The refusals of the backbone are counted as they happen, so an outage is not
// one of them: tests/integration takes a component its permission away.
const (
	deniedAccess = "backbone-access"
	noticedIn    = 30 * time.Second
)

func TestAServiceThatCannotReachWhatItNeedsIsAliveAndSaysItIsNotReady(t *testing.T) {
	services := release.served(t)
	answer, err := release.silence(slices.Concat(brokers, stores)...)
	noticing, cancel := context.WithTimeout(t.Context(), noticedIn)
	defer cancel()
	var asking sync.WaitGroup
	ready, alive := make([]int, len(services)), make([]int, len(services))
	for index, service := range services {
		asking.Go(func() {
			harness.AwaitCondition(noticing, 500*time.Millisecond, func() bool {
				ready[index] = release.verdict(service, "/readyz")
				return ready[index] == http.StatusServiceUnavailable
			})
			alive[index] = release.verdict(service, "/healthz")
		})
	}
	asking.Wait()
	if answer != nil {
		if answering := answer(); err == nil {
			err = answering
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := release.ready(services...); err != nil {
		t.Errorf("with everything they need back: %v", err)
	}

	for index, service := range services {
		t.Run(service, func(t *testing.T) {
			if ready[index] != http.StatusServiceUnavailable || alive[index] != http.StatusOK {
				t.Errorf("it answers %d of its readiness and %d of its health, want 503 and 200", ready[index], alive[index])
			}
			lines, err := release.logged(service)
			if err != nil {
				t.Fatal(err)
			}
			var named []string
			for _, said := range lines {
				if said.event == "readiness_changed" && said.held["status"] == "degraded" {
					named = nil
					for field := range said.held {
						if check, degraded := strings.CutPrefix(field, "degraded."); degraded {
							named = append(named, check)
						}
					}
				}
			}
			slices.Sort(named)
			declared := slices.DeleteFunc(slices.Sorted(slices.Values(release.contract.Services[service].Readiness)), func(check string) bool { return check == deniedAccess })
			if !slices.Equal(named, declared) {
				t.Errorf("it says it cannot reach %v, and its contract declares %v", named, declared)
			}
		})
	}
}
