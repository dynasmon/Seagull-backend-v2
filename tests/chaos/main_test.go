//go:build chaos

package chaos_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/devpki"
)

// The platform every scenario fails: the executables of this commit, and the
// broker and store of a Compose project the suite owns, migrated once by the
// platform's own jobs before the first scenario runs.
type installation struct {
	binaries   string
	logs       string
	composer   string
	brokers    string
	linked     string
	listener   string
	smallDisk  string
	replicated string
	store      string
	alerts     string
	material   string
	principals string
	run        string
	topics     broker.Topology
	authority  *devpki.Authority
	secured    *securedBackbone
}

var installed *installation

func TestMain(m *testing.M) {
	code, err := run(m)
	if err != nil {
		fmt.Fprintf(os.Stderr, "chaos: %v\n", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func run(m *testing.M) (int, error) {
	settings := map[string]string{}
	for _, name := range []string{"BINARIES", "LOGS", "COMPOSE", "BROKERS", "LINKED_BROKERS", "LINKED_LISTENER", "SMALL_DISK_BROKERS", "REPLICATED_BROKERS", "EVENT_STORE", "ALERT_STORE"} {
		settings[name] = strings.TrimSpace(os.Getenv("SEAGULL_CHAOS_" + name))
		if settings[name] == "" {
			return m.Run(), nil
		}
	}
	material, err := os.MkdirTemp("", "seagull-chaos-")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.RemoveAll(material) }()

	token := make([]byte, 3)
	if _, err := rand.Read(token); err != nil {
		return 0, err
	}
	prepared := &installation{
		binaries:   settings["BINARIES"],
		logs:       settings["LOGS"],
		composer:   settings["COMPOSE"],
		brokers:    settings["BROKERS"],
		linked:     settings["LINKED_BROKERS"],
		listener:   settings["LINKED_LISTENER"],
		smallDisk:  settings["SMALL_DISK_BROKERS"],
		replicated: settings["REPLICATED_BROKERS"],
		store:      settings["EVENT_STORE"],
		alerts:     settings["ALERT_STORE"],
		material:   material,
		principals: filepath.Join(material, "store-principals"),
		run:        hex.EncodeToString(token),
	}
	if err := prepared.prepare(); err != nil {
		return 0, err
	}
	installed = prepared
	return m.Run(), nil
}

func (i *installation) prepare() error {
	if err := os.MkdirAll(i.logs, 0o750); err != nil {
		return err
	}
	if err := os.Mkdir(i.principals, 0o700); err != nil {
		return err
	}
	for _, grant := range clickhouse.Grants() {
		password := make([]byte, 32)
		if _, err := rand.Read(password); err != nil {
			return err
		}
		path := filepath.Join(i.principals, string(grant.Component))
		if err := os.WriteFile(path, []byte(hex.EncodeToString(password)), 0o600); err != nil {
			return err
		}
	}

	authority, err := devpki.NewAuthority("Seagull chaos agents", 24*time.Hour)
	if err != nil {
		return err
	}
	server, err := authority.IssueServer("ingest-gateway", []string{"localhost", "127.0.0.1"}, 24*time.Hour)
	if err != nil {
		return err
	}
	for name, content := range map[string][]byte{
		"gateway.pem":     server.CertificatePEM,
		"gateway-key.pem": server.PrivateKeyPEM,
		"agent-ca.pem":    authority.Material().CertificatePEM,
	} {
		if err := os.WriteFile(filepath.Join(i.material, name), content, 0o600); err != nil {
			return err
		}
	}
	i.authority = authority

	if i.topics, err = i.declared(); err != nil {
		return err
	}
	if err := i.prepareBackbone("redpanda", "backbone-migrator"); err != nil {
		return err
	}
	if err := i.migrate("store-migrator", "store-migrator", map[string]string{
		"SEAGULL_EVENT_STORE_ADDRESS":  i.store,
		"SEAGULL_EVENT_STORE_DATABASE": storeDatabase,
		"SEAGULL_EVENT_STORE_TLS":      "false",
		"SEAGULL_STORE_PRINCIPALS_DIR": i.principals,
	}); err != nil {
		return err
	}
	return i.migrate("control-migrator", "control-migrator", i.alertStore())
}

// A production Redpanda acknowledges a record once it is on disk; the image
// the development stack runs turns write caching on, which acknowledges from
// memory (ADR 41), and starts without fsync. The suite fails its brokers as
// production brokers fail, so it runs each as one: compose.chaos.yaml has each
// sync its writes, and write caching is turned off here.
func (i *installation) prepareBackbone(service, log string) error {
	if said, err := i.composeOutput("exec", "-T", service, "rpk", "cluster", "config", "set", "write_caching_default", "false"); err != nil {
		return fmt.Errorf("turn the write caching of %s off: %w\n%s", service, err, said)
	}
	settings := i.backbone()
	if i.secured != nil {
		password, err := i.secured.password(migrator)
		if err != nil {
			return err
		}
		settings["SEAGULL_BACKBONE_SASL_PASSWORD"] = password
		settings["SEAGULL_BACKBONE_PRINCIPALS_DIR"] = i.secured.principals
	}
	if err := i.migrate(migrator, log, settings); err != nil {
		return err
	}
	return i.writesThrough(i.topics.Events.Name)
}

func (i *installation) newClient(options ...kgo.Opt) (*kgo.Client, error) {
	reaching := []kgo.Opt{kgo.SeedBrokers(strings.Split(i.brokers, ",")...)}
	if i.secured != nil {
		secured, err := i.secured.superuser()
		if err != nil {
			return nil, err
		}
		reaching = append(reaching, secured...)
	}
	return kgo.NewClient(append(reaching, options...)...)
}

func (i *installation) writesThrough(topic string) error {
	client, err := i.newClient()
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	described, err := kadm.NewClient(client).DescribeTopicConfigs(ctx, topic)
	if err != nil {
		return fmt.Errorf("describe %s: %w", topic, err)
	}
	held, err := described.On(topic, nil)
	if err != nil {
		return fmt.Errorf("describe %s: %w", topic, err)
	}
	for _, entry := range held.Configs {
		if entry.Key == "write.caching" && entry.MaybeValue() == "false" {
			return nil
		}
	}
	return fmt.Errorf("%s does not have write.caching off, so the broker would acknowledge from memory", topic)
}

func (i *installation) migrate(job, name string, settings map[string]string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, filepath.Join(i.binaries, job))
	command.Env = environment(settings)
	said, err := command.CombinedOutput()
	if writeErr := os.WriteFile(filepath.Join(i.logs, name+".log"), said, 0o600); writeErr != nil {
		err = errors.Join(err, writeErr)
	}
	if err != nil {
		return fmt.Errorf("%s: %w\n%s", job, err, said)
	}
	return nil
}

func (i *installation) composeOutput(arguments ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "sh", "-c", i.composer+` "$@"`, "compose")
	command.Args = append(command.Args, arguments...)
	return command.CombinedOutput()
}

func need(t *testing.T) *installation {
	t.Helper()
	if installed == nil {
		t.Skip("make test-chaos builds the executables and starts the project this suite fails")
	}
	return installed
}

func environment(settings map[string]string) []string {
	listed := make([]string, 0, len(settings))
	for name, value := range settings {
		listed = append(listed, name+"="+value)
	}
	return listed
}
