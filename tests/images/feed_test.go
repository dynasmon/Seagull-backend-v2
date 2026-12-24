//go:build images

package images_test

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	feedHost    = "advisories"
	feedFollows = "Debian"
	exposed     = "images-exposed"
	fixedIn     = "2.0-1"
)

// The advisories of one distribution, laid out as OSV exports them and served
// from the host's own address on the network the importer leaves by. Records
// can be held back, so that the importer is caught owing what it was told of.
type feed struct {
	server *http.Server
	export string

	mu      sync.Mutex
	listed  map[string]time.Time
	holding chan struct{}
}

func listen(address string, certificate tls.Certificate) (*feed, error) {
	listener, err := net.Listen("tcp", net.JoinHostPort(address, "0"))
	if err != nil {
		return nil, err
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	f := &feed{export: "https://" + net.JoinHostPort(feedHost, port), listed: map[string]time.Time{}}
	routes := http.NewServeMux()
	routes.HandleFunc("GET /"+feedFollows+"/modified_id.csv", f.index)
	routes.HandleFunc("GET /"+feedFollows+"/{record}", f.record)
	f.server = &http.Server{Handler: routes, ReadHeaderTimeout: 10 * time.Second, TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}}
	go func() { _ = f.server.ServeTLS(listener, "", "") }()
	return f, nil
}

func (f *feed) close() error { return f.server.Close() }

func (f *feed) advise(count int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for range count {
		f.listed[fmt.Sprintf("DEBIAN-CVE-2026-%05d", 90_000+len(f.listed))] = time.Now().UTC().Truncate(time.Microsecond)
	}
}

func (f *feed) advised() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Sorted(maps.Keys(f.listed))
}

func (f *feed) hold() (release func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	held := make(chan struct{})
	f.holding = held
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.holding = nil
		close(held)
	}
}

func (f *feed) index(answer http.ResponseWriter, asked *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	version := fmt.Sprintf("%q", fmt.Sprint(len(f.listed)))
	if asked.Header.Get("If-None-Match") == version {
		answer.WriteHeader(http.StatusNotModified)
		return
	}
	answer.Header().Set("ETag", version)
	for id, modified := range f.listed {
		_, _ = fmt.Fprintf(answer, "%s,%s\n", modified.Format(time.RFC3339Nano), id)
	}
}

func (f *feed) record(answer http.ResponseWriter, asked *http.Request) {
	id := strings.TrimSuffix(asked.PathValue("record"), ".json")
	f.mu.Lock()
	modified, known := f.listed[id]
	held := f.holding
	f.mu.Unlock()
	if !known {
		http.NotFound(answer, asked)
		return
	}
	if held != nil {
		select {
		case <-held:
		case <-asked.Context().Done():
			return
		}
	}
	_ = json.NewEncoder(answer).Encode(map[string]any{
		"schema_version": "1.7.0",
		"id":             id,
		"modified":       modified.Format(time.RFC3339Nano),
		"published":      modified.Format(time.RFC3339Nano),
		"upstream":       []string{strings.TrimPrefix(id, "DEBIAN-")},
		"details":        "A package the fleet of this suite installs, vulnerable until it is upgraded.",
		"affected": []map[string]any{{
			"package": map[string]string{"ecosystem": "Debian:12", "name": exposed},
			"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": fixedIn}}}},
		}},
	})
}

// What a container calls the host is the gateway of the engine's own bridge.
func (p *platform) hostAddress() (string, error) {
	gateway, err := p.docker("network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}")
	return strings.TrimSpace(string(gateway)), err
}
