//go:build chaos

package chaos_test

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

const linkChunk = 16 << 10

type way int

const (
	sent way = iota
	answered
)

// A link the suite stands between a process and what it reaches, as a network
// stands between them. Parted, it holds what either end sends, as a partition
// holds packets until it heals: a connection open across it resumes where it
// stopped, and one opened meanwhile is accepted and leads nowhere. Deafened, it
// carries what the process sends and holds what it is answered, so a request
// takes effect and its answer never comes. Narrowed, it carries every chunk at
// a rate it is given.
type link struct {
	listener net.Listener
	target   string
	carrying sync.WaitGroup

	mu      sync.Mutex
	held    [2]bool
	rate    int
	changed chan struct{}
	closed  bool
	open    map[net.Conn]struct{}
}

func startLink(t *testing.T, listen, target string) *link {
	t.Helper()
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatalf("listen on %s for the link to %s: %v", listen, target, err)
	}
	started := &link{listener: listener, target: target, changed: make(chan struct{}), open: map[net.Conn]struct{}{}}
	started.carrying.Add(1)
	go started.accept()
	t.Cleanup(started.close)
	return started
}

func (l *link) address() string { return l.listener.Addr().String() }

func (l *link) part() { l.set([2]bool{true, true}, 0) }

func (l *link) deafen() { l.set([2]bool{false, true}, 0) }

func (l *link) narrow(bytesPerSecond int) { l.set([2]bool{}, bytesPerSecond) }

func (l *link) heal() { l.set([2]bool{}, 0) }

func (l *link) set(held [2]bool, rate int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.held, l.rate = held, rate
	close(l.changed)
	l.changed = make(chan struct{})
}

func (l *link) passing(direction way) (int, bool) {
	for {
		l.mu.Lock()
		closed, held, rate, changed := l.closed, l.held[direction], l.rate, l.changed
		l.mu.Unlock()
		switch {
		case closed:
			return 0, false
		case !held:
			return rate, true
		}
		<-changed
	}
}

func (l *link) accept() {
	defer l.carrying.Done()
	for {
		client, err := l.listener.Accept()
		if err != nil {
			return
		}
		if !l.track(client) {
			_ = client.Close()
			return
		}
		l.carrying.Add(1)
		go l.carry(client)
	}
}

func (l *link) carry(client net.Conn) {
	defer l.carrying.Done()
	defer l.release(client)
	if _, open := l.passing(sent); !open {
		return
	}
	server, err := net.DialTimeout("tcp", l.target, 10*time.Second)
	if err != nil {
		return
	}
	if !l.track(server) {
		_ = server.Close()
		return
	}
	defer l.release(server)
	var pumps sync.WaitGroup
	pumps.Add(2)
	go func() {
		defer pumps.Done()
		l.pump(client, server, sent)
	}()
	go func() {
		defer pumps.Done()
		l.pump(server, client, answered)
	}()
	pumps.Wait()
}

// Nothing is read while its way is held, so what an end sends waits in the
// sockets and their windows fill, as they do behind a partition; what was read
// before the hold waits here, and none of it is ever dropped.
func (l *link) pump(from, to net.Conn, direction way) {
	buffer := make([]byte, linkChunk)
	for {
		if _, open := l.passing(direction); !open {
			return
		}
		read, err := from.Read(buffer)
		if read > 0 {
			rate, open := l.passing(direction)
			if !open {
				return
			}
			if rate > 0 {
				time.Sleep(time.Duration(read) * time.Second / time.Duration(rate))
			}
			if _, err := to.Write(buffer[:read]); err != nil {
				_ = from.Close()
				_ = to.Close()
				return
			}
		}
		if err != nil {
			closing, halfOpen := to.(*net.TCPConn)
			if errors.Is(err, io.EOF) && halfOpen {
				_ = closing.CloseWrite()
			} else {
				_ = from.Close()
				_ = to.Close()
			}
			return
		}
	}
}

func (l *link) track(connection net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.open[connection] = struct{}{}
	return true
}

func (l *link) release(connection net.Conn) {
	l.mu.Lock()
	delete(l.open, connection)
	l.mu.Unlock()
	_ = connection.Close()
}

func (l *link) close() {
	l.mu.Lock()
	l.closed = true
	close(l.changed)
	l.changed = make(chan struct{})
	for connection := range l.open {
		_ = connection.Close()
	}
	l.mu.Unlock()
	_ = l.listener.Close()
	l.carrying.Wait()
}
