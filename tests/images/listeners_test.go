//go:build images

package images_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/devpki"
)

func identity(authority *devpki.Authority, subject string) (tls.Certificate, error) {
	issued, err := authority.IssueCaller(subject, []string{tenant}, lasting)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(issued.CertificatePEM, issued.PrivateKeyPEM)
}

func authorityOf(authority *devpki.Authority) (*x509.CertPool, error) {
	return pool(authority.Material().CertificatePEM)
}

// asked opens one connection and puts one request to it: under TLS 1.3 a
// server refuses a client's certificate after the client's side of the
// handshake is done, so only an answer says it was taken.
func (p *platform) asked(address string, settings *tls.Config) (*http.Response, uint16, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	opened, err := p.dial(ctx, "tcp", address)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = opened.Close() }()
	if err := opened.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return nil, 0, err
	}
	var version uint16
	if settings != nil {
		secured := tls.Client(opened, settings)
		if err := secured.HandshakeContext(ctx); err != nil {
			return nil, 0, err
		}
		opened, version = secured, secured.ConnectionState().Version
	}
	if _, err := fmt.Fprintf(opened, "GET /v1/descriptor HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", address); err != nil {
		return nil, version, err
	}
	answer, err := http.ReadResponse(bufio.NewReader(opened), nil)
	if err != nil {
		return nil, version, err
	}
	defer func() { _ = answer.Body.Close() }()
	_, _ = io.Copy(io.Discard, answer.Body)
	return answer, version, nil
}

func TestEveryListenerSpeaksTLS13AloneAndRefusesWhoeverItDoesNotKnow(t *testing.T) {
	release.served(t)
	agents, operators := release.material.agents, release.material.operators
	for _, listener := range []struct {
		address string
		own     *devpki.Authority
		other   *devpki.Authority
	}{
		{"ingest-gateway:8443", agents, operators},
		{"query-api:8444", operators, agents},
		{"control-api:8445", operators, agents},
		{"control-api:8446", agents, operators},
		{"control-api:8447", agents, nil},
	} {
		t.Run(listener.address, func(t *testing.T) {
			host, _, _ := net.SplitHostPort(listener.address)
			trusted, err := authorityOf(listener.own)
			if err != nil {
				t.Fatal(err)
			}
			speaking := func(authority *devpki.Authority, newest uint16) *tls.Config {
				settings := &tls.Config{RootCAs: trusted, ServerName: host, MinVersion: tls.VersionTLS12, MaxVersion: newest}
				if authority != nil {
					presented, err := identity(authority, analyst)
					if err != nil {
						t.Fatal(err)
					}
					settings.Certificates = []tls.Certificate{presented}
				}
				return settings
			}

			known := listener.own
			if listener.other == nil {
				known = nil
			}
			answer, version, err := release.asked(listener.address, speaking(known, tls.VersionTLS13))
			if err != nil {
				t.Fatalf("a client it knows was refused: %v", err)
			}
			if version != tls.VersionTLS13 {
				t.Errorf("a client that offers TLS 1.2 and 1.3 was spoken to in %s", tls.VersionName(version))
			}
			t.Logf("a client it knows is answered %d in %s", answer.StatusCode, tls.VersionName(version))

			if answer, _, err := release.asked(listener.address, nil); err == nil && answer.StatusCode != http.StatusBadRequest {
				t.Errorf("a request in the clear was answered %d", answer.StatusCode)
			}
			refused := map[string]*tls.Config{"no more than TLS 1.2": speaking(known, tls.VersionTLS12)}
			if listener.other != nil {
				refused["no certificate"] = speaking(nil, tls.VersionTLS13)
				refused["a certificate of an authority nobody named"] = speaking(release.material.strangers, tls.VersionTLS13)
				refused["a certificate of the other trust domain"] = speaking(listener.other, tls.VersionTLS13)
			}
			for offered, settings := range refused {
				if answer, _, err := release.asked(listener.address, settings); err == nil {
					t.Errorf("a client offering %s was answered %d", offered, answer.StatusCode)
				} else {
					t.Logf("a client offering %s: %v", offered, err)
				}
			}
		})
	}
}
