//go:build images

package images_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/url"
	"os"
	"time"

	chgo "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

const storeAdministrator = "seagull"

// The suite reads the stores and the backbone as an operator would, over the
// same listeners the images are given: there is no other.
func (p *platform) telemetryStore() (driver.Conn, error) {
	trusted, err := pool(p.material.stores.Material().CertificatePEM)
	if err != nil {
		return nil, err
	}
	return chgo.Open(&chgo.Options{
		Addr: []string{"clickhouse:9440"},
		Auth: chgo.Auth{Database: "seagull", Username: storeAdministrator, Password: p.material.passwords["stores/clickhouse-password"]},
		DialContext: func(ctx context.Context, address string) (net.Conn, error) {
			return p.dialTLS(ctx, "tcp", address, trusted)
		},
		DialTimeout: 5 * time.Second,
		ReadTimeout: time.Minute,
	})
}

func (p *platform) controlStore(ctx context.Context) (*pgx.Conn, error) {
	settings, err := pgx.ParseConfig((&url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(storeAdministrator, p.material.passwords["stores/postgres-password"]),
		Host:     "postgres:5432",
		Path:     "/seagull",
		RawQuery: url.Values{"sslmode": {"verify-full"}, "sslrootcert": {p.material.path("trust", "stores.pem")}}.Encode(),
	}).String())
	if err != nil {
		return nil, err
	}
	settings.LookupFunc = func(_ context.Context, host string) ([]string, error) { return []string{host}, nil }
	settings.DialFunc = p.dial
	return pgx.ConnectConfig(ctx, settings)
}

func (p *platform) backbone(options ...kgo.Opt) (*kgo.Client, error) {
	authorities, err := os.ReadFile(p.material.path("trust", "backbone.pem"))
	if err != nil {
		return nil, err
	}
	trusted, err := pool(authorities)
	if err != nil {
		return nil, err
	}
	seeds := make([]string, 0, len(brokers))
	for _, broker := range brokers {
		seeds = append(seeds, net.JoinHostPort(broker, "9092"))
	}
	return kgo.NewClient(append([]kgo.Opt{
		kgo.SeedBrokers(seeds...),
		kgo.Dialer(func(ctx context.Context, network, address string) (net.Conn, error) {
			return p.dialTLS(ctx, network, address, trusted)
		}),
		kgo.SASL(scram.Auth{User: harness.Migrator, Pass: p.material.passwords["backbone/"+harness.Migrator]}.AsSha256Mechanism()),
	}, options...)...)
}

func (p *platform) dialTLS(ctx context.Context, network, address string, trusted *x509.CertPool) (net.Conn, error) {
	opened, err := p.dial(ctx, network, address)
	if err != nil {
		return nil, err
	}
	host, _, _ := net.SplitHostPort(address)
	secured := tls.Client(opened, &tls.Config{RootCAs: trusted, ServerName: host, MinVersion: tls.VersionTLS12})
	if err := secured.HandshakeContext(ctx); err != nil {
		_ = opened.Close()
		return nil, err
	}
	return secured, nil
}
