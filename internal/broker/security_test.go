package broker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	platformmetrics "github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
)

func authenticated(user, password string) Security {
	return Security{TLS: true, Mechanism: MechanismScramSHA256, User: user, Password: config.Secret(password)}
}

func TestTheBackboneUsesTLSByDefault(t *testing.T) {
	loaded := loadedSecurity(t, map[string]string{"SEAGULL_BACKBONE_SASL_MECHANISM": MechanismNone, "SEAGULL_BACKBONE_DURABILITY": Development.String()})

	if !loaded.TLS {
		t.Fatal("the backbone defaulted to plaintext")
	}
}

func TestTheBackboneAuthenticationPostureMustBeExplicit(t *testing.T) {
	parser := config.New(func(string) (string, bool) { return "", false })

	LoadSecurity(parser, "event-writer")

	if parser.Err() == nil {
		t.Fatal("the backbone silently defaulted to unauthenticated")
	}
}

func TestPlaintextIsAPostureAndNotAnAccident(t *testing.T) {
	var plain Security

	if err := plain.Validate(); err != nil {
		t.Fatalf("a development backbone was refused: %v", err)
	}
	if plain.Encrypted() || plain.Authenticated() {
		t.Error("a backbone with nothing configured reported itself as secured")
	}
}

// Credentials on a plaintext connection are read by anything on the path, so
// the combination is refused rather than left to a deployment to notice.
func TestAuthenticatingOverPlaintextIsRefused(t *testing.T) {
	over := authenticated("seagull", "hunter2")
	over.TLS = false

	if err := over.Validate(); err == nil {
		t.Error("a password was allowed to cross the network in the clear")
	}
}

func TestHalfAnAuthenticationIsRefused(t *testing.T) {
	cases := map[string]Security{
		"a mechanism with no user":     {TLS: true, Mechanism: MechanismScramSHA512},
		"a user with no password":      {TLS: true, Mechanism: MechanismScramSHA256, User: "seagull"},
		"a user with no mechanism":     {TLS: true, User: "seagull"},
		"a password with no mechanism": {TLS: true, Password: config.Secret("hunter2")},
		"tls material with tls off":    {CAFile: "authority.pem"},
		"a tls name with tls off":      {ServerName: "broker.example"},
		"a certificate with no key":    {TLS: true, CertFile: "client.pem"},
		"a key with no certificate":    {TLS: true, KeyFile: "client-key.pem"},
	}

	for name, held := range cases {
		if err := held.Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestASecuredBackboneCarriesItsOptionsIntoEveryClient(t *testing.T) {
	held := authenticated("seagull", "hunter2")

	options, err := held.options()
	if err != nil {
		t.Fatalf("a secured backbone was refused: %v", err)
	}
	plain, err := Security{}.options()
	if err != nil {
		t.Fatalf("a development backbone was refused: %v", err)
	}
	if len(options) != len(plain)+2 {
		t.Errorf("a secured backbone contributes %d client options beyond a plain one, want tls and a mechanism", len(options)-len(plain))
	}
	if !held.Encrypted() || !held.Authenticated() {
		t.Error("a secured backbone did not report itself as secured")
	}
}

func TestAnAuthorityThatCarriesNoCertificateIsRefused(t *testing.T) {
	directory := t.TempDir()
	empty := filepath.Join(directory, "authority.pem")
	if err := os.WriteFile(empty, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write a file: %v", err)
	}

	if _, err := (Security{TLS: true, CAFile: empty}).options(); err == nil {
		t.Error("a file carrying no certificate was accepted as an authority")
	}
}

func TestTheMechanismsOnOfferAreTheOnesTheParserAdmits(t *testing.T) {
	for _, mechanism := range []string{MechanismNone, MechanismScramSHA256, MechanismScramSHA512} {
		user, password := "", ""
		if mechanism != MechanismNone {
			user, password = "seagull", "hunter2"
		}
		durability := Production.String()
		if mechanism == MechanismNone {
			durability = Development.String()
		}
		t.Setenv("SEAGULL_BACKBONE_SASL_MECHANISM", mechanism)
		t.Setenv("SEAGULL_BACKBONE_TLS", "true")
		t.Setenv("SEAGULL_BACKBONE_SASL_USER", user)
		t.Setenv("SEAGULL_BACKBONE_SASL_PASSWORD", password)
		t.Setenv("SEAGULL_BACKBONE_DURABILITY", durability)

		parser := config.FromEnvironment()
		held := LoadSecurity(parser, "event-writer")
		if err := parser.Err(); err != nil {
			t.Fatalf("%s was refused by the parser: %v", mechanism, err)
		}
		if _, err := held.options(); err != nil {
			t.Errorf("%s was refused: %v", mechanism, err)
		}
	}
}

func readSecurity(environment map[string]string) (Security, error) {
	parser := config.New(func(key string) (string, bool) {
		value, given := environment[key]
		return value, given
	})
	held := LoadSecurity(parser, "event-writer")
	return held, parser.Err()
}

func loadedSecurity(t *testing.T, environment map[string]string) Security {
	t.Helper()
	held, err := readSecurity(environment)
	if err != nil {
		t.Fatalf("load the backbone security: %v", err)
	}
	return held
}

func TestAProductionBackboneIsReachedOverTLSByProcessesThatEachAuthenticate(t *testing.T) {
	directory := t.TempDir()
	certificate, key := filepath.Join(directory, "client.pem"), filepath.Join(directory, "client-key.pem")
	for _, path := range []string{certificate, key} {
		if err := os.WriteFile(path, []byte("material"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, environment := range map[string]map[string]string{
		"plaintext":                        {"SEAGULL_BACKBONE_TLS": "false", "SEAGULL_BACKBONE_SASL_MECHANISM": MechanismNone},
		"encrypted and anonymous":          {"SEAGULL_BACKBONE_SASL_MECHANISM": MechanismNone},
		"a client certificate and no sasl": {"SEAGULL_BACKBONE_SASL_MECHANISM": MechanismNone, "SEAGULL_BACKBONE_TLS_CERT": certificate, "SEAGULL_BACKBONE_TLS_KEY": key},
	} {
		_, err := readSecurity(environment)
		switch {
		case err == nil:
			t.Errorf("%s was read as a production backbone", name)
		case environment["SEAGULL_BACKBONE_TLS"] == "false" && !strings.Contains(err.Error(), "SEAGULL_BACKBONE_TLS=false"):
			t.Errorf("%s was refused without naming the setting that turned tls off: %v", name, err)
		}
		environment["SEAGULL_BACKBONE_DURABILITY"] = Development.String()
		if _, err := readSecurity(environment); err != nil {
			t.Errorf("%s was refused for a declared development backbone: %v", name, err)
		}
	}
	if _, err := readSecurity(map[string]string{"SEAGULL_BACKBONE_SASL_MECHANISM": MechanismScramSHA512, "SEAGULL_BACKBONE_SASL_PASSWORD": "hunter2"}); err != nil {
		t.Errorf("an encrypted backbone every process authenticates to was refused: %v", err)
	}
}

// A process that learns its backbone is refused only when it opens a client has
// already gone to its store, and reports whichever of the two is down.
func TestSettingsThatContradictEachOtherAreRefusedWithTheRestOfTheConfiguration(t *testing.T) {
	for name, environment := range map[string]map[string]string{
		"a password in the clear": {"SEAGULL_BACKBONE_TLS": "false", "SEAGULL_BACKBONE_SASL_MECHANISM": MechanismScramSHA256, "SEAGULL_BACKBONE_SASL_PASSWORD": "hunter2"},
		"no password":             {"SEAGULL_BACKBONE_SASL_MECHANISM": MechanismScramSHA256},
		"an unknown mechanism":    {"SEAGULL_BACKBONE_SASL_MECHANISM": "plain", "SEAGULL_BACKBONE_SASL_PASSWORD": "hunter2"},
	} {
		_, err := readSecurity(environment)
		if err == nil {
			t.Errorf("%s was read as a backbone", name)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s was refused by repeating the password: %v", name, err)
		}
	}
	_, err := readSecurity(nil)
	if err == nil || strings.Count(err.Error(), "SEAGULL_") != 1 {
		t.Errorf("with no mechanism named the refusal was %v, want the missing setting alone", err)
	}
}

func TestAComponentAuthenticatesAsItselfUnlessToldOtherwise(t *testing.T) {
	itself := loadedSecurity(t, map[string]string{"SEAGULL_BACKBONE_SASL_MECHANISM": MechanismScramSHA256, "SEAGULL_BACKBONE_SASL_PASSWORD": "hunter2"})
	if itself.User != "event-writer" {
		t.Errorf("the event writer authenticates as %q", itself.User)
	}
	told := loadedSecurity(t, map[string]string{"SEAGULL_BACKBONE_SASL_MECHANISM": MechanismScramSHA256, "SEAGULL_BACKBONE_SASL_USER": "superuser", "SEAGULL_BACKBONE_SASL_PASSWORD": "hunter2"})
	if told.User != "superuser" {
		t.Errorf("a named user became %q", told.User)
	}
	nobody := loadedSecurity(t, map[string]string{"SEAGULL_BACKBONE_SASL_MECHANISM": MechanismNone, "SEAGULL_BACKBONE_DURABILITY": Development.String()})
	if nobody.User != "" {
		t.Errorf("a backbone that authenticates nobody was given user %q", nobody.User)
	}
}

func TestEveryClientIsGivenItsTimeoutsAndReadLimitAndReportsWhatItIsRefused(t *testing.T) {
	plain, err := Security{}.options()
	if err != nil {
		t.Fatal(err)
	}
	observed, err := Security{}.Observed(NewDenials(platformmetrics.New("security-test"))).options()
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) != 4 {
		t.Errorf("a client is built with %d stated limits, want the dial and request timeouts, the idle timeout and the read ceiling", len(plain))
	}
	if len(observed) != len(plain)+1 {
		t.Errorf("an observed client carries %d options beyond a plain one, want its hooks", len(observed)-len(plain))
	}
}
