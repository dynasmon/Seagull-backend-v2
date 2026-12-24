//go:build images

package images_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/devpki"
	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

const lasting = 24 * time.Hour

// Everything the platform is told to trust or to prove itself with. An image
// runs as a user the host does not have, so each file is readable by everyone,
// inside a directory only whoever runs the suite can enter.
type material struct {
	directory string
	agents    *devpki.Authority
	operators *devpki.Authority
	strangers *devpki.Authority
	stores    *devpki.Authority
	feed      tls.Certificate
	passwords map[string]string
}

func mint(directory string, topology broker.Topology) (*material, error) {
	if err := os.RemoveAll(directory); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	minted := &material{directory: directory, passwords: map[string]string{}}
	for _, authority := range []struct {
		held **devpki.Authority
		name string
	}{
		{&minted.agents, "Seagull images agents"},
		{&minted.operators, "Seagull images operators"},
		{&minted.strangers, "Seagull images strangers"},
		{&minted.stores, "Seagull images stores"},
	} {
		made, err := devpki.NewAuthority(authority.name, lasting)
		if err != nil {
			return nil, err
		}
		*authority.held = made
	}
	for _, write := range []func() error{minted.writeStores, minted.writeListeners, minted.writeFeed, minted.writeAudit} {
		if err := write(); err != nil {
			return nil, err
		}
	}
	return minted, minted.writePrincipals(topology)
}

func (m *material) path(elements ...string) string {
	return filepath.Join(append([]string{m.directory}, elements...)...)
}

func (m *material) write(name string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(m.path(name)), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(m.path(name), content, 0o644); err != nil {
		return err
	}
	return os.Chmod(m.path(name), 0o644)
}

func (m *material) password(name string) error {
	m.passwords[name] = rand.Text()
	return m.write(name, []byte(m.passwords[name]))
}

func (m *material) writeStores() error {
	authority := m.stores.Material().CertificatePEM
	for _, name := range []string{"trust/stores.pem", "stores/authority.pem"} {
		if err := m.write(name, authority); err != nil {
			return err
		}
	}
	for _, store := range []string{"clickhouse", "postgres"} {
		issued, err := m.stores.IssueServer(store, []string{store}, lasting)
		if err != nil {
			return err
		}
		if err := m.write("stores/"+store+".pem", issued.CertificatePEM); err != nil {
			return err
		}
		if err := m.write("stores/"+store+"-key.pem", issued.PrivateKeyPEM); err != nil {
			return err
		}
		if err := m.password("stores/" + store + "-password"); err != nil {
			return err
		}
	}
	return nil
}

func (m *material) writePrincipals(topology broker.Topology) error {
	principals := []string{"backbone/" + harness.Migrator}
	for _, grant := range topology.Grants() {
		principals = append(principals, "backbone/"+string(grant.Component))
	}
	for _, grant := range clickhouse.Grants() {
		principals = append(principals, "store/"+string(grant.Component))
	}
	for _, principal := range principals {
		if err := m.password(principal); err != nil {
			return err
		}
	}
	return nil
}

func (m *material) writeListeners() error {
	agents := devpki.Domain{Authority: m.agents.Material(), Servers: map[string]devpki.Material{}, Clients: map[string]devpki.Material{}}
	operators := devpki.Domain{Authority: m.operators.Material(), Servers: map[string]devpki.Material{}, Clients: map[string]devpki.Material{}}
	for _, server := range []struct {
		domain    devpki.Domain
		authority *devpki.Authority
		name      string
		host      string
	}{
		{agents, m.agents, "gateway", "ingest-gateway"},
		{agents, m.agents, "renewal", "control-api"},
		{operators, m.operators, "control-api", "control-api"},
		{operators, m.operators, "query-api", "query-api"},
	} {
		issued, err := server.authority.IssueServer(server.host, []string{server.host}, lasting)
		if err != nil {
			return err
		}
		server.domain.Servers[server.name] = issued
	}
	for _, client := range []struct {
		domain    devpki.Domain
		authority *devpki.Authority
		name      string
		subject   string
	}{
		{agents, m.agents, "agent", "images-agent"},
		{operators, m.operators, "caller", analyst},
		{operators, m.operators, "admin", administrator},
		{operators, m.operators, "tenant-admin", "dev-tenant-admin"},
	} {
		issued, err := client.authority.IssueCaller(client.subject, []string{tenant}, lasting)
		if err != nil {
			return err
		}
		client.domain.Clients[client.name] = issued
	}
	if err := os.MkdirAll(m.path("pki"), 0o755); err != nil {
		return err
	}
	if _, err := devpki.Write(m.path("pki"), agents, operators); err != nil {
		return err
	}
	written, err := filepath.Glob(m.path("pki", "*.pem"))
	if err != nil {
		return err
	}
	for _, file := range written {
		if err := os.Chmod(file, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (m *material) writeFeed() error {
	authority, err := devpki.NewAuthority("Seagull images advisories", lasting)
	if err != nil {
		return err
	}
	issued, err := authority.IssueServer(feedHost, []string{feedHost}, lasting)
	if err != nil {
		return err
	}
	if m.feed, err = tls.X509KeyPair(issued.CertificatePEM, issued.PrivateKeyPEM); err != nil {
		return err
	}
	return m.write("trust/feed.pem", authority.Material().CertificatePEM)
}

func (m *material) writeAudit() error {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	signing, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return err
	}
	checking, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return err
	}
	if err := m.write("audit/signing-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: signing})); err != nil {
		return err
	}
	return m.write("audit/public-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: checking}))
}

func (m *material) trustBackbone(authorities ...[]byte) error {
	return m.write("trust/backbone.pem", bytes.Join(authorities, []byte("\n")))
}

func pool(authorities ...[]byte) (*x509.CertPool, error) {
	trusted := x509.NewCertPool()
	for _, authority := range authorities {
		if !trusted.AppendCertsFromPEM(authority) {
			return nil, fmt.Errorf("no authority in %q", authority)
		}
	}
	return trusted, nil
}
