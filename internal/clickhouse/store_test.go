package clickhouse

import (
	"os"
	"testing"

	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
)

func TestTheAnalyticalStoreUsesTLSByDefault(t *testing.T) {
	parser := config.New(func(key string) (string, bool) {
		if key == "SEAGULL_EVENT_STORE_ADDRESS" {
			return "clickhouse.example:9440", true
		}
		return "", false
	})

	loaded := LoadConfig("SEAGULL_EVENT_STORE", parser, "event-writer")

	if err := parser.Err(); err != nil {
		t.Fatal(err)
	}
	if !loaded.TLS {
		t.Fatal("the analytical store defaulted to plaintext")
	}
}

// A component reaches the store as itself unless its deployment names another
// user, and its password is read from a file as every secret may be.
func TestAComponentReachesTheStoreAsItsOwnUserUnlessToldOtherwise(t *testing.T) {
	password := t.TempDir() + "/password"
	if err := os.WriteFile(password, []byte("the query-api password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{
		"SEAGULL_QUERY_STORE_ADDRESS":       "clickhouse.example:9440",
		"SEAGULL_QUERY_STORE_PASSWORD_FILE": password,
	}
	parser := config.New(func(key string) (string, bool) {
		value, given := settings[key]
		return value, given
	})
	loaded := LoadConfig("SEAGULL_QUERY_STORE", parser, "query-api")
	if err := parser.Err(); err != nil {
		t.Fatal(err)
	}
	if loaded.User != "query-api" || loaded.Password.Reveal() != "the query-api password" {
		t.Errorf("reached the store as %q with %d characters of password", loaded.User, len(loaded.Password.Reveal()))
	}

	settings["SEAGULL_QUERY_STORE_USER"] = "reader"
	if named := LoadConfig("SEAGULL_QUERY_STORE", parser, "query-api"); named.User != "reader" {
		t.Errorf("a user the deployment named was replaced by %q", named.User)
	}
}

func TestAnalyticalStoreTLSOptionsCannotBeIgnored(t *testing.T) {
	if _, err := (Config{ServerName: "clickhouse.example"}).tls(); err == nil {
		t.Fatal("a server name was accepted with analytical store tls off")
	}
}
