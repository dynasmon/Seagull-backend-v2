package config

import (
	"fmt"
	"log/slog"
	"os"
	"strings"
)

const redacted = "[redacted]"

type Secret string

func (s Secret) Reveal() string { return string(s) }

func (s Secret) Empty() bool { return len(s) == 0 }

func (s Secret) String() string { return redacted }

func (s Secret) GoString() string { return redacted }

func (s Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

func (s Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

func (s Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// One file per name, in one directory: the shape of a Kubernetes Secret mounted
// as a volume. Only the files named are read, through a root that no name or
// link may leave, so what else the directory holds is never opened.
func ReadSecrets(directory string, names []string) (map[string]Secret, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fmt.Errorf("open the secrets: %w", err)
	}
	defer func() { _ = root.Close() }()

	read := make(map[string]Secret, len(names))
	for _, name := range names {
		content, err := root.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read the secret of %s: %w", name, err)
		}
		secret := strings.TrimSpace(string(content))
		if secret == "" {
			return nil, fmt.Errorf("the secret of %s is empty", name)
		}
		read[name] = Secret(secret)
	}
	return read, nil
}
