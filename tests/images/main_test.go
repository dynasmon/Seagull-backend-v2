//go:build images

// Package images_test holds every image of a release to one checklist, on the
// platform of deploy/compose.images.yaml: the archives themselves, by the
// digests listed beside them, run as production runs them.
package images_test

import (
	"fmt"
	"os"
	"sync"
	"testing"
)

var release *platform

func TestMain(m *testing.M) {
	code, err := run(m)
	if err != nil {
		fmt.Fprintf(os.Stderr, "images: %v\n", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func run(m *testing.M) (code int, err error) {
	settings := map[string]string{}
	for _, name := range []string{"ARCHIVES", "COMPOSE", "DIRECTORY"} {
		settings[name] = os.Getenv("SEAGULL_IMAGES_" + name)
		if settings[name] == "" {
			return 0, fmt.Errorf("SEAGULL_IMAGES_%s is not set: make test-images names the images and the project this suite runs them in", name)
		}
	}
	release, err = prepare(settings["ARCHIVES"], settings["COMPOSE"], settings["DIRECTORY"])
	if err != nil {
		return 0, err
	}
	defer func() {
		if closing := release.close(); err == nil {
			err = closing
		}
	}()
	return m.Run(), release.steady()
}

// A phase is a state of the platform every test shares, entered once by the
// first test that needs it, so any one test can be run on its own.
type phase struct {
	once sync.Once
	err  error
}

func (p *phase) enter(t *testing.T, enter func() error) {
	t.Helper()
	p.once.Do(func() { p.err = enter() })
	if p.err != nil {
		t.Fatal(p.err)
	}
}
