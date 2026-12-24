package postgres

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/devpki"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
)

func TestTheControlStoreVerifiesTLSByDefault(t *testing.T) {
	parser := config.New(func(key string) (string, bool) {
		if key == "SEAGULL_ALERT_STORE_ADDRESS" {
			return "postgres.example:5432", true
		}
		return "", false
	})

	loaded := LoadConfig("SEAGULL_ALERT_STORE", parser)

	if err := parser.Err(); err != nil {
		t.Fatal(err)
	}
	if loaded.SSLMode != "verify-full" {
		t.Fatalf("expected verify-full, got %q", loaded.SSLMode)
	}
}

func TestAnUnknownControlStoreTLSModeIsRejected(t *testing.T) {
	parser := config.New(func(key string) (string, bool) {
		switch key {
		case "SEAGULL_ALERT_STORE_ADDRESS":
			return "postgres.example:5432", true
		case "SEAGULL_ALERT_STORE_SSLMODE":
			return "sometimes", true
		default:
			return "", false
		}
	})

	LoadConfig("SEAGULL_ALERT_STORE", parser)

	if err := parser.Err(); err == nil {
		t.Fatal("expected the unknown sslmode to be rejected")
	}
}

func TestAControlStoreSignedByAPrivateAuthorityIsTrustedOnlyOnceTheAuthorityIsNamed(t *testing.T) {
	authority, err := devpki.NewAuthority("a deployment's own authority", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	named := filepath.Join(t.TempDir(), "authority.pem")
	if err := os.WriteFile(named, authority.Material().CertificatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	address, trusted := listenAsAControlStore(t, authority)

	for _, test := range []struct {
		name      string
		authority string
		trusted   bool
	}{
		{"named", named, true},
		{"unnamed", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			loaded := loadedFrom(t, map[string]string{
				"SEAGULL_ALERT_STORE_ADDRESS": address,
				"SEAGULL_ALERT_STORE_TLS_CA":  test.authority,
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			store, err := New(ctx, loaded)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = store.Close() }()
			if err := store.Ping(ctx); err == nil {
				t.Fatal("the listener is no store, and it was reached")
			}
			if got := <-trusted; got != test.trusted {
				t.Fatalf("the store was trusted: %t, want %t", got, test.trusted)
			}
		})
	}
}

func TestAnAuthorityNamedForAControlStoreReachedInTheClearIsRejected(t *testing.T) {
	named := filepath.Join(t.TempDir(), "authority.pem")
	if err := os.WriteFile(named, []byte("unread"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded := loadedFrom(t, map[string]string{
		"SEAGULL_ALERT_STORE_ADDRESS": "postgres.example:5432",
		"SEAGULL_ALERT_STORE_SSLMODE": "disable",
		"SEAGULL_ALERT_STORE_TLS_CA":  named,
	})
	if err := loaded.Validate(); err == nil {
		t.Fatal("expected an authority nothing would be checked against to be rejected")
	}
}

func loadedFrom(t *testing.T, settings map[string]string) Config {
	t.Helper()
	parser := config.New(func(key string) (string, bool) {
		value, set := settings[key]
		return value, set
	})
	loaded := LoadConfig("SEAGULL_ALERT_STORE", parser)
	if err := parser.Err(); err != nil {
		t.Fatal(err)
	}
	return loaded
}

// It answers what a client asks before TLS and hands over its certificate, and
// says for every connection whether the client went on.
func listenAsAControlStore(t *testing.T, authority *devpki.Authority) (string, <-chan bool) {
	t.Helper()
	issued, err := authority.IssueServer("store", []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keypair, err := tls.X509KeyPair(issued.CertificatePEM, issued.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	trusted := make(chan bool, 8)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			if _, err := io.ReadFull(connection, make([]byte, 8)); err == nil {
				_, _ = connection.Write([]byte("S"))
				server := tls.Server(connection, &tls.Config{Certificates: []tls.Certificate{keypair}, MinVersion: tls.VersionTLS12})
				trusted <- server.HandshakeContext(context.Background()) == nil
			}
			_ = connection.Close()
		}
	}()
	return listener.Addr().String(), trusted
}
