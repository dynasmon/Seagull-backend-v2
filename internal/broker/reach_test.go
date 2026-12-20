package broker

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
)

const readinessBudget = 2 * time.Second

type pinged interface {
	Ping(context.Context) error
	Close()
}

func TestEveryBackboneClientIsReadyWhileTheBrokerItWouldAskFirstHangs(t *testing.T) {
	hung := hungBroker(t)
	brokers := []string{hung, answeringBroker(t, false, hung)}
	config := Config{Brokers: brokers, Topic: stream, MaxMessageBytes: 1 << 20, ClientID: "reach-test"}
	read := NewConsumerMetrics(metrics.New("reach-test"))

	for name, build := range map[string]func() (pinged, error){
		"advisories":     func() (pinged, error) { return NewAdvisories(config) },
		"agent findings": func() (pinged, error) { return NewAgentFindings(config) },
		"admissions":     func() (pinged, error) { return NewAgents(config) },
		"assessments":    func() (pinged, error) { return NewAssessments(config) },
		"audit":          func() (pinged, error) { return NewAudit(config) },
		"beacons":        func() (pinged, error) { return NewBeacons(config) },
		"detections":     func() (pinged, error) { return NewDetections(config) },
		"findings":       func() (pinged, error) { return NewFindings(config) },
		"inventory":      func() (pinged, error) { return NewInventory(config) },
		"events":         func() (pinged, error) { return NewPublisher(config) },
		"refusals":       func() (pinged, error) { return NewRefusals(config) },
		"rulesets":       func() (pinged, error) { return NewRulesets(config) },
		"status":         func() (pinged, error) { return NewStatus(config) },
		"quarantine":     func() (pinged, error) { return NewQuarantine(config, stream, read) },
		"state log":      func() (pinged, error) { return NewStateLog(config, 10) },
		"positions":      func() (pinged, error) { return NewPositions(brokers, "reach-test", Security{}) },
		"provisioner":    func() (pinged, error) { return NewProvisioner(brokers, "reach-test", Security{}) },
		"consumer": func() (pinged, error) {
			return NewConsumer(ConsumerConfig{Brokers: brokers, Topic: stream, Group: "reach-test", MaxRecords: 10, FetchMaxWait: time.Second, Metrics: read, Logger: slog.New(slog.DiscardHandler)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client, err := build()
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			if waited, err := pingWithin(client, readinessBudget); err != nil {
				t.Errorf("the %s client was not ready after %v while broker 0 hung and broker 1 answered: %v", name, waited, err)
			}
		})
	}
}

func TestABackboneClientIsReadyWhileTheFirstBrokerOfItsClusterHangs(t *testing.T) {
	answering := answeringBroker(t, false, hungBroker(t))
	client, err := kgo.NewClient(kgo.SeedBrokers(answering))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	status := &Status{client: client, topic: stream}

	learned, cancel := context.WithTimeout(context.Background(), readinessBudget)
	defer cancel()
	if err := client.Ping(learned); err != nil {
		t.Fatalf("the client did not learn its cluster from the broker that answers: %v", err)
	}
	if known := client.DiscoveredBrokers(); len(known) != 2 {
		t.Fatalf("the client knows %d brokers of its cluster, want 2", len(known))
	}

	if waited, err := pingWithin(status, readinessBudget); err != nil {
		t.Errorf("the client was not ready after %v while broker 0 of its cluster hung and broker 1 answered: %v", waited, err)
	}
}

func TestABackboneClientNamesTheRefusalOfOneBrokerWhileAnotherHangs(t *testing.T) {
	client, err := kgo.NewClient(
		kgo.SeedBrokers(hungBroker(t), answeringBroker(t, true)),
		kgo.SASL(scram.Auth{User: "status-projector", Pass: "not its password"}.AsSha256Mechanism()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	status := &Status{client: client, topic: stream}

	if _, err := pingWithin(status, readinessBudget); !errors.Is(err, ErrNotAuthenticated) {
		t.Errorf("the client said %v while one broker refused its credentials and the other hung, want the refusal named", err)
	}
}

func TestABackboneClientIsNotReadyWhileNoBrokerAnswers(t *testing.T) {
	status, err := NewStatus(Config{Brokers: []string{hungBroker(t), hungBroker(t)}, Topic: stream, MaxMessageBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer status.Close()

	waited, err := pingWithin(status, readinessBudget)
	if err == nil {
		t.Fatal("the client was ready while no broker answered")
	}
	if waited > readinessBudget+time.Second {
		t.Errorf("the client took %v to say it was not ready, past its budget of %v", waited, readinessBudget)
	}
}

func pingWithin(client pinged, budget time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	started := time.Now()
	err := client.Ping(ctx)
	return time.Since(started), err
}

// The kernel completes the handshake of a connection to a listener that never
// accepts, and nothing reads what the client writes: a paused broker.
func hungBroker(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener.Addr().String()
}

// A broker that answers what a client asks to learn its cluster, naming the
// brokers before it as nodes 0, 1 and so on and itself as the last; a refusing
// one refuses the credentials of every client that authenticates.
func answeringBroker(t *testing.T, refusing bool, before ...string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	var cluster []kmsg.MetadataResponseBroker
	for node, address := range append(before, listener.Addr().String()) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			t.Fatal(err)
		}
		number, err := strconv.ParseInt(port, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		cluster = append(cluster, kmsg.MetadataResponseBroker{NodeID: int32(node), Host: host, Port: int32(number)})
	}

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go answer(conn, cluster, refusing)
		}
	}()
	return listener.Addr().String()
}

func answer(conn net.Conn, cluster []kmsg.MetadataResponseBroker, refusing bool) {
	defer func() { _ = conn.Close() }()
	for {
		var size [4]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		frame := make([]byte, binary.BigEndian.Uint32(size[:]))
		if _, err := io.ReadFull(conn, frame); err != nil || len(frame) < 10 {
			return
		}
		key, version := int16(binary.BigEndian.Uint16(frame[0:])), int16(binary.BigEndian.Uint16(frame[2:]))
		correlation, body := frame[4:8], frame[10:]
		if named := int16(binary.BigEndian.Uint16(frame[8:])); named > 0 {
			body = body[named:]
		}
		request := kmsg.RequestForKey(key)
		if request == nil {
			return
		}
		request.SetVersion(version)
		if request.IsFlexible() {
			if len(body) == 0 || body[0] != 0 {
				return
			}
			body = body[1:]
		}
		if err := request.ReadFrom(body); err != nil {
			return
		}

		response := request.ResponseKind()
		switch request := request.(type) {
		case *kmsg.ApiVersionsRequest:
			versions := response.(*kmsg.ApiVersionsResponse)
			for _, supported := range []kmsg.Request{request, &kmsg.MetadataRequest{}, &kmsg.SASLHandshakeRequest{}, &kmsg.SASLAuthenticateRequest{}} {
				versions.ApiKeys = append(versions.ApiKeys, kmsg.ApiVersionsResponseApiKey{ApiKey: supported.Key(), MaxVersion: supported.MaxVersion()})
			}
		case *kmsg.MetadataRequest:
			learned := response.(*kmsg.MetadataResponse)
			learned.Brokers = cluster
			learned.ControllerID = cluster[len(cluster)-1].NodeID
			for _, asked := range request.Topics {
				unknown := kmsg.NewMetadataResponseTopic()
				unknown.Topic, unknown.TopicID, unknown.ErrorCode = asked.Topic, asked.TopicID, kerr.UnknownTopicOrPartition.Code
				learned.Topics = append(learned.Topics, unknown)
			}
		case *kmsg.SASLHandshakeRequest:
			response.(*kmsg.SASLHandshakeResponse).SupportedMechanisms = []string{request.Mechanism}
		case *kmsg.SASLAuthenticateRequest:
			if !refusing {
				return
			}
			response.(*kmsg.SASLAuthenticateResponse).ErrorCode = kerr.SaslAuthenticationFailed.Code
		default:
			return
		}

		header := append(make([]byte, 4, 64), correlation...)
		if response.IsFlexible() && key != kmsg.ApiVersions.Int16() {
			header = append(header, 0)
		}
		message := response.AppendTo(header)
		binary.BigEndian.PutUint32(message, uint32(len(message)-4))
		if _, err := conn.Write(message); err != nil {
			return
		}
	}
}
