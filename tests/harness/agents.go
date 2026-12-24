//go:build chaos || images || soak

package harness

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/devpki"
)

func AgentClient(t *testing.T, authority *devpki.Authority, id string) *http.Client {
	t.Helper()
	return &http.Client{Timeout: 30 * time.Second, Transport: AgentTransport(t, authority, id, 24*time.Hour)}
}

func AgentTransport(t *testing.T, authority *devpki.Authority, id string, validity time.Duration) *http.Transport {
	t.Helper()
	issued, err := authority.IssueClient(id, validity)
	if err != nil {
		t.Fatalf("issue the certificate of %s: %v", id, err)
	}
	keypair, err := tls.X509KeyPair(issued.CertificatePEM, issued.PrivateKeyPEM)
	if err != nil {
		t.Fatalf("load the certificate of %s: %v", id, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(authority.Material().CertificatePEM) {
		t.Fatal("the certificate of the agents' authority is unusable")
	}
	return &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{keypair}, MinVersion: tls.VersionTLS13},
		MaxIdleConnsPerHost: 2,
	}
}
