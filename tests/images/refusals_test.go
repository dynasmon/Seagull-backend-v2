//go:build images

package images_test

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const refusesWithin = 20 * time.Second

var settingName = regexp.MustCompile(`SEAGULL_[A-Z0-9_]+\*?`)

// refuse runs an image where it reaches nothing, so a configuration it should
// have refused leaves it waiting for a broker or a store until it is given up.
func (p *platform) refuse(t *testing.T, listed image, mounts string, settings ...string) string {
	t.Helper()
	name := "seagull-images-refusal-" + strings.ToLower(strings.NewReplacer("/", "-", "#", "-").Replace(t.Name()[strings.Index(t.Name(), "/")+1:]))
	arguments := []string{"run", "--rm", "--name", name, "--label", "com.docker.compose.project=seagull-images",
		"--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"}
	if mounts != "" {
		arguments = append(arguments, "--volumes-from", mounts)
	}
	for _, setting := range settings {
		arguments = append(arguments, "--env", setting)
	}
	ctx, cancel := context.WithTimeout(t.Context(), refusesWithin)
	defer cancel()
	command := exec.CommandContext(ctx, "docker", append(arguments, listed.reference)...)
	command.Env = p.settings
	var refused bytes.Buffer
	command.Stderr = &refused
	err := command.Run()
	if ctx.Err() != nil {
		_, _ = p.docker("rm", "--force", name)
		t.Fatalf("it was still running after %s: %s", refusesWithin, refused.String())
	}
	var exited *exec.ExitError
	if !errors.As(err, &exited) {
		t.Fatalf("it went on with the configuration (%v): %s", err, refused.String())
	}
	said := strings.TrimSpace(refused.String())
	if exited.ExitCode() != 1 || !strings.HasPrefix(said, listed.Component+": ") {
		t.Errorf("it exited %d saying %q, want a refusal it reports itself", exited.ExitCode(), said)
	}
	return said
}

func TestAnInvalidConfigurationIsRefusedByName(t *testing.T) {
	components := slices.Clone(release.served(t))
	for job := range release.migrated(t) {
		components = append(components, job)
	}
	running, err := release.inspect(components...)
	if err != nil {
		t.Fatal(err)
	}
	for _, listed := range release.images.images {
		complete := running[listed.Component]
		t.Run(listed.Component, func(t *testing.T) {
			t.Run("nothing set", func(t *testing.T) {
				t.Parallel()
				if named := settingsIn(release.refuse(t, listed, "")); len(named) == 0 {
					t.Error("it named no setting it is missing")
				}
			})
			for name, unfit := range map[string]struct {
				settings []string
				named    string
			}{
				"one setting unreadable":  {settings: []string{"SEAGULL_LOG_LEVEL=loudest"}, named: "SEAGULL_LOG_LEVEL"},
				"a backbone in the clear": {settings: []string{"SEAGULL_BACKBONE_TLS=false", "SEAGULL_BACKBONE_TLS_CA="}, named: "SEAGULL_BACKBONE_*"},
			} {
				if name == "a backbone in the clear" && !slices.Contains(complete.Config.Env, "SEAGULL_BACKBONE_TLS=true") {
					continue
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					said := release.refuse(t, listed, complete.ID, append(slices.Clone(complete.Config.Env), unfit.settings...)...)
					if named := settingsIn(said); !slices.Equal(named, []string{unfit.named}) {
						t.Errorf("it named %v, want %s alone: %s", named, unfit.named, said)
					}
				})
			}
		})
	}
}

func settingsIn(said string) []string {
	return slices.Compact(slices.Sorted(slices.Values(settingName.FindAllString(said, -1))))
}
