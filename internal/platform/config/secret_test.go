package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSecret(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEverySecretIsReadFromTheFileNamedAfterIt(t *testing.T) {
	directory := t.TempDir()
	writeSecret(t, filepath.Join(directory, "event-writer"), "first password\n")
	writeSecret(t, filepath.Join(directory, "query-api"), "second password")
	writeSecret(t, filepath.Join(directory, "unrelated"), "")

	read, err := ReadSecrets(directory, []string{"event-writer", "query-api"})
	if err != nil {
		t.Fatalf("read the secrets: %v", err)
	}
	if len(read) != 2 || read["event-writer"].Reveal() != "first password" || read["query-api"].Reveal() != "second password" {
		t.Errorf("read %d secrets", len(read))
	}
}

func TestAMountedSecretIsReadThroughItsLinks(t *testing.T) {
	directory := t.TempDir()
	writeSecret(t, filepath.Join(directory, "..2026_12_01_15_30_00.1", "query-api"), "mounted")
	if err := os.Symlink("..2026_12_01_15_30_00.1", filepath.Join(directory, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", "query-api"), filepath.Join(directory, "query-api")); err != nil {
		t.Fatal(err)
	}

	read, err := ReadSecrets(directory, []string{"query-api"})
	if err != nil || read["query-api"].Reveal() != "mounted" {
		t.Fatalf("read %v, %v", read, err)
	}
}

func TestASecretMissingEmptyOrOutsideTheDirectoryIsRefused(t *testing.T) {
	for name, prepare := range map[string]func(directory, outside string) string{
		"missing": func(string, string) string { return "query-api" },
		"empty": func(directory, _ string) string {
			writeSecret(t, filepath.Join(directory, "query-api"), " \n")
			return "query-api"
		},
		"linked outside": func(directory, outside string) string {
			if err := os.Symlink(outside, filepath.Join(directory, "query-api")); err != nil {
				t.Fatal(err)
			}
			return "query-api"
		},
		"named outside": func(string, outside string) string { return filepath.Join("..", filepath.Base(outside)) },
	} {
		parent := t.TempDir()
		directory, outside := filepath.Join(parent, "secrets"), filepath.Join(parent, "elsewhere")
		writeSecret(t, outside, "a password from somewhere else")
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		asked := prepare(directory, outside)
		if read, err := ReadSecrets(directory, []string{asked}); err == nil {
			t.Errorf("%s: read %d secrets", name, len(read))
		} else if strings.Contains(err.Error(), "somewhere else") {
			t.Errorf("%s: the refusal carries the secret: %v", name, err)
		}
	}
}

func TestADirectoryThatCannotBeOpenedIsRefused(t *testing.T) {
	if read, err := ReadSecrets(filepath.Join(t.TempDir(), "absent"), []string{"query-api"}); err == nil {
		t.Errorf("read %d secrets from a directory that does not exist", len(read))
	}
}
