//go:build chaos || images || soak

package harness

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
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/devpki"
)

// Where a suite's installation runs: the executables a commit built, the
// directory their logs go to, the Compose project holding the broker and the
// stores, and their addresses. Suite names the tenant its agents are admitted
// into, and prefixes what the installation names for it. Validity is how long
// the certificates it mints last.
//
// Backbone is what the suite declares of the backbone over what every suite
// shares.
type Settings struct {
	Suite      string
	Binaries   string
	Logs       string
	Composer   string
	Brokers    string
	EventStore string
	AlertStore string
	Material   string
	Validity   time.Duration
	Backbone   map[string]string
}

// The platform a suite runs: the executables of a commit, and the broker and
// stores of a Compose project the suite owns, migrated once by the platform's
// own jobs before the suite's first scenario runs.
type Installation struct {
	suite      string
	Binaries   string
	Logs       string
	Composer   string
	brokers    string
	Store      string
	alerts     string
	Material   string
	Principals string
	Run        string
	validity   time.Duration
	backbone   map[string]string
	Topics     broker.Topology
	Authority  *devpki.Authority
	Secured    *SecuredBackbone
}

func Prepare(settings Settings) (*Installation, error) {
	if settings.Validity <= 0 {
		return nil, fmt.Errorf("the certificates of the %s installation are given a validity of %s", settings.Suite, settings.Validity)
	}
	token := make([]byte, 3)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}
	prepared := &Installation{
		suite:      settings.Suite,
		Binaries:   settings.Binaries,
		Logs:       settings.Logs,
		Composer:   settings.Composer,
		brokers:    settings.Brokers,
		Store:      settings.EventStore,
		alerts:     settings.AlertStore,
		Material:   settings.Material,
		Principals: filepath.Join(settings.Material, "store-principals"),
		Run:        hex.EncodeToString(token),
		validity:   settings.Validity,
		backbone:   settings.Backbone,
	}
	if err := prepared.prepare(); err != nil {
		return nil, err
	}
	return prepared, nil
}

func (i *Installation) Reaching(brokers string, secured *SecuredBackbone) (*Installation, error) {
	reached := *i
	reached.brokers, reached.Secured = brokers, secured
	topics, err := reached.declared()
	if err != nil {
		return nil, err
	}
	reached.Topics = topics
	return &reached, nil
}

func (i *Installation) prepare() error {
	if err := os.MkdirAll(i.Logs, 0o750); err != nil {
		return err
	}
	if err := os.Mkdir(i.Principals, 0o700); err != nil {
		return err
	}
	for _, grant := range clickhouse.Grants() {
		password := make([]byte, 32)
		if _, err := rand.Read(password); err != nil {
			return err
		}
		path := filepath.Join(i.Principals, string(grant.Component))
		if err := os.WriteFile(path, []byte(hex.EncodeToString(password)), 0o600); err != nil {
			return err
		}
	}

	authority, err := devpki.NewAuthority("Seagull "+i.suite+" agents", i.validity)
	if err != nil {
		return err
	}
	server, err := authority.IssueServer("ingest-gateway", []string{"localhost", "127.0.0.1"}, i.validity)
	if err != nil {
		return err
	}
	for name, content := range map[string][]byte{
		"gateway.pem":     server.CertificatePEM,
		"gateway-key.pem": server.PrivateKeyPEM,
		"agent-ca.pem":    authority.Material().CertificatePEM,
	} {
		if err := os.WriteFile(filepath.Join(i.Material, name), content, 0o600); err != nil {
			return err
		}
	}
	i.Authority = authority

	if i.Topics, err = i.declared(); err != nil {
		return err
	}
	if err := i.PrepareBackbone("redpanda", "backbone-migrator"); err != nil {
		return err
	}
	if err := i.migrate("store-migrator", "store-migrator", map[string]string{
		"SEAGULL_EVENT_STORE_ADDRESS":  i.Store,
		"SEAGULL_EVENT_STORE_DATABASE": StoreDatabase,
		"SEAGULL_EVENT_STORE_TLS":      "false",
		"SEAGULL_STORE_PRINCIPALS_DIR": i.Principals,
	}); err != nil {
		return err
	}
	return i.migrate("control-migrator", "control-migrator", i.AlertStore())
}

// A production Redpanda acknowledges a record once it is on disk; the image
// the development stack runs turns write caching on, which acknowledges from
// memory (ADR 41), and starts without fsync. A suite holds its brokers to
// what production brokers do, so it runs each as one: its Compose file has
// each sync its writes, and write caching is turned off here.
func (i *Installation) PrepareBackbone(service, log string) error {
	if said, err := i.ComposeOutput("exec", "-T", service, "rpk", "cluster", "config", "set", "write_caching_default", "false"); err != nil {
		return fmt.Errorf("turn the write caching of %s off: %w\n%s", service, err, said)
	}
	settings := i.Backbone()
	if i.Secured != nil {
		password, err := i.Secured.Password(Migrator)
		if err != nil {
			return err
		}
		settings["SEAGULL_BACKBONE_SASL_PASSWORD"] = password
		settings["SEAGULL_BACKBONE_PRINCIPALS_DIR"] = i.Secured.Principals
	}
	if err := i.migrate(Migrator, log, settings); err != nil {
		return err
	}
	return i.writesThrough(i.Topics.Events.Name)
}

func (i *Installation) newClient(options ...kgo.Opt) (*kgo.Client, error) {
	reaching := []kgo.Opt{kgo.SeedBrokers(strings.Split(i.brokers, ",")...)}
	if i.Secured != nil {
		secured, err := i.Secured.superuser()
		if err != nil {
			return nil, err
		}
		reaching = append(reaching, secured...)
	}
	return kgo.NewClient(append(reaching, options...)...)
}

func (i *Installation) writesThrough(topic string) error {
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

func (i *Installation) migrate(job, name string, settings map[string]string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, filepath.Join(i.Binaries, job))
	command.Env = environment(settings)
	said, err := command.CombinedOutput()
	if writeErr := os.WriteFile(filepath.Join(i.Logs, name+".log"), said, 0o600); writeErr != nil {
		err = errors.Join(err, writeErr)
	}
	if err != nil {
		return fmt.Errorf("%s: %w\n%s", job, err, said)
	}
	return nil
}

func (i *Installation) ComposeOutput(arguments ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "sh", "-c", i.Composer+` "$@"`, "compose")
	command.Args = append(command.Args, arguments...)
	return command.CombinedOutput()
}

func environment(settings map[string]string) []string {
	listed := make([]string, 0, len(settings))
	for name, value := range settings {
		listed = append(listed, name+"="+value)
	}
	return listed
}
