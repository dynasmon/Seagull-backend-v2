//go:build chaos

package chaos_test

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
)

// A secured backbone runs as production runs it: every client reaches it over
// TLS and authenticates as a principal held to its grant. Each component's
// password is a file named for it, the superuser's among them, which the suite
// itself uses as an operator would.
type securedBackbone struct {
	authority  string
	principals string
}

const migrator = "backbone-migrator"

func (s *securedBackbone) password(component string) (string, error) {
	password, err := os.ReadFile(filepath.Join(s.principals, component))
	if err != nil {
		return "", fmt.Errorf("read the backbone password of %s: %w", component, err)
	}
	return string(password), nil
}

func (s *securedBackbone) security() (broker.Security, error) {
	password, err := s.password(migrator)
	if err != nil {
		return broker.Security{}, err
	}
	return broker.Security{
		TLS:       true,
		CAFile:    s.authority,
		Mechanism: broker.MechanismScramSHA256,
		User:      migrator,
		Password:  config.Secret(password),
	}, nil
}

func (s *securedBackbone) superuser() ([]kgo.Opt, error) {
	authorities, err := os.ReadFile(s.authority)
	if err != nil {
		return nil, err
	}
	trusted := x509.NewCertPool()
	if !trusted.AppendCertsFromPEM(authorities) {
		return nil, fmt.Errorf("%s holds no authority", s.authority)
	}
	password, err := s.password(migrator)
	if err != nil {
		return nil, err
	}
	return []kgo.Opt{
		kgo.DialTLSConfig(&tls.Config{RootCAs: trusted, MinVersion: tls.VersionTLS12}),
		kgo.SASL(scram.Auth{User: migrator, Pass: password}.AsSha256Mechanism()),
	}, nil
}
