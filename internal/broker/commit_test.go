package broker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
)

// What franz-go hands back when it gave a commit up because the broker it went
// to was gone: the refused dial itself, as it wraps it.
func unreachedBroker(t *testing.T) error {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := listener.Addr().String()
	_ = listener.Close()
	conn, err := net.Dial("tcp", gone)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("%s answered after its listener closed", gone)
	}
	return fmt.Errorf("unable to dial: %w", err)
}

func TestACommitThatReachedNoBrokerIsMadeAgain(t *testing.T) {
	gone := unreachedBroker(t)
	attempts := 0
	commit := func(context.Context) error {
		attempts++
		if attempts == 1 {
			return gone
		}
		return nil
	}

	if err := commitAgain(context.Background(), commit, time.Second, time.Millisecond); err != nil {
		t.Fatalf("a commit that reached no broker once was given up: %v", err)
	}
	if attempts != 2 {
		t.Errorf("the commit was attempted %d times, want 2", attempts)
	}
}

func TestARefusedCommitIsNotMadeAgain(t *testing.T) {
	attempts := 0
	commit := func(context.Context) error {
		attempts++
		return kerr.GroupAuthorizationFailed
	}

	if err := commitAgain(context.Background(), commit, time.Second, time.Millisecond); !errors.Is(err, kerr.GroupAuthorizationFailed) {
		t.Fatalf("a refused commit ended with %v, want the refusal", err)
	}
	if attempts != 1 {
		t.Errorf("a refused commit was attempted %d times, want 1", attempts)
	}
}

func TestACommitThatReachesNoBrokerIsGivenUpWithinItsBudget(t *testing.T) {
	gone := unreachedBroker(t)
	attempts := 0
	commit := func(context.Context) error {
		attempts++
		return gone
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	began := time.Now()
	err := commitAgain(ctx, commit, 50*time.Millisecond, 10*time.Millisecond)
	if took := time.Since(began); !errors.Is(err, gone) || took > time.Second {
		t.Fatalf("a commit that reaches no broker ended with %v after %s, want the refused dial within its 50ms budget", err, took)
	}
	if attempts < 2 {
		t.Errorf("the commit was attempted %d times within its budget, want it made again", attempts)
	}
}
