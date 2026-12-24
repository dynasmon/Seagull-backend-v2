package architecture_test

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var (
	makesImages  = regexp.MustCompile(`(?m)^\s*make (?:-C \S+ )?images\b`)
	checksImages = regexp.MustCompile(`(?m)^\s*make test-images\b`)
)

func (w workflow) after(job, before string) bool {
	for _, needed := range w.Jobs[job].Needs {
		if needed == before || w.after(needed, before) {
			return true
		}
	}
	return false
}

func (j workflowJob) writes() []string {
	var granted []string
	for permission, level := range j.Permissions {
		if level == "write" {
			granted = append(granted, permission)
		}
	}
	slices.Sort(granted)
	return granted
}

func (j workflowJob) runs(command *regexp.Regexp) bool {
	for _, step := range j.Steps {
		if command.MatchString(step.Run) {
			return true
		}
	}
	return false
}

func released(t *testing.T) (workflow, []string) {
	t.Helper()
	release, found := workflows(t)["release.yml"]
	if !found {
		t.Fatal("no workflow releases the platform")
	}
	var publishing []string
	for _, name := range slices.Sorted(maps.Keys(release.Jobs)) {
		if release.Jobs[name].Uses == "" && len(release.Jobs[name].writes()) > 0 {
			publishing = append(publishing, name)
		}
	}
	if len(publishing) == 0 {
		t.Fatal("no job of the release may write anything, so it publishes nothing")
	}
	return release, publishing
}

func TestNothingIsReleasedFromATagNobodySigned(t *testing.T) {
	release, _ := released(t)
	if !release.Jobs["signature"].runs(regexp.MustCompile(`make verify-tag TAG="\$GITHUB_REF_NAME"`)) {
		t.Fatal("the release verifies no signature of its tag")
	}
	for name := range release.Jobs {
		if name != "signature" && !release.after(name, "signature") {
			t.Errorf("%s may run before the signature of the tag is verified", name)
		}
	}
	for name, parsed := range workflows(t) {
		trigger, onPush := parsed.On["push"]
		pushed, _ := trigger.(map[string]any)
		_, tagged := pushed["tags"]
		_, branched := pushed["branches"]
		if onPush && (tagged || !branched) && name != "release.yml" {
			t.Errorf("%s runs on a tag whose signature nothing verified", name)
		}
	}
}

func TestAReleaseIsPublishedOnlyOnceItsCommitPassedWhatMainRequires(t *testing.T) {
	release, publishing := released(t)
	for _, required := range []string{"ci.yml", "codeql.yml", "images.yml"} {
		called := ""
		for name, job := range release.Jobs {
			if job.Uses == "./.github/workflows/"+required {
				called = name
			}
		}
		if called == "" {
			t.Errorf("the release does not run %s on the tagged commit", required)
			continue
		}
		for _, name := range publishing {
			if !release.after(name, called) {
				t.Errorf("%s publishes without waiting for %s", name, required)
			}
		}
	}
}

// Whatever a job runs can use what the job may write, so nothing this
// repository compiles, pulls or scans with ever runs beside the token that
// publishes under the project's name.
func TestAJobThatPublishesRunsNothingOfTheRepository(t *testing.T) {
	for file, parsed := range workflows(t) {
		for name, job := range parsed.Jobs {
			granted := slices.DeleteFunc(job.writes(), func(permission string) bool { return permission == "security-events" })
			if len(granted) == 0 {
				continue
			}
			if file != "release.yml" {
				t.Errorf("%s, job %s: only a release writes %s", file, name, strings.Join(granted, ", "))
			}
			for _, step := range job.Steps {
				if strings.HasPrefix(step.Uses, "actions/checkout@") {
					t.Errorf("%s, job %s: it may write %s and checks the repository out", file, name, strings.Join(granted, ", "))
				}
			}
			signs := slices.Contains(granted, "id-token") || slices.Contains(granted, "packages") || slices.Contains(granted, "attestations")
			if signs && job.Environment != "release" {
				t.Errorf("%s, job %s: it may write %s without waiting for the environment that approves a release", file, name, strings.Join(granted, ", "))
			}
		}
	}
}

func TestAJobThatTakesTheBuiltImagesHoldsThemToWhatTheirBuildersListed(t *testing.T) {
	for file, listed := range map[string]string{"release.yml": "needs.images.outputs.images", "images.yml": "needs.build.outputs.images"} {
		var parsed struct {
			Jobs map[string]yaml.Node `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(read(t, ".github", "workflows", file), &parsed); err != nil {
			t.Fatal(err)
		}
		takers := 0
		for name, job := range parsed.Jobs {
			written, err := yaml.Marshal(&job)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(written), "actions/download-artifact@") {
				continue
			}
			takers++
			if !strings.Contains(string(written), listed) {
				t.Errorf("%s of %s takes the built images as any job of the run could have left them", name, file)
			}
		}
		if takers == 0 {
			t.Errorf("no job of %s takes the built images, so this rule holds nothing", file)
		}
	}
}

func TestEveryImageIsHeldToTheChecklistBeforeItIsPublishedAndEveryDay(t *testing.T) {
	declared := workflows(t)
	checked := false
	for _, job := range declared["images.yml"].Jobs {
		checked = checked || job.runs(checksImages)
	}
	if !checked {
		t.Error("no job of images.yml runs the images it built")
	}
	for _, file := range []string{"release.yml", "scheduled.yml"} {
		called := false
		for _, job := range declared[file].Jobs {
			called = called || job.Uses == "./.github/workflows/images.yml"
		}
		if !called {
			t.Errorf("%s does not run images.yml", file)
		}
	}
}

func TestTheChecklistRunsEveryComponent(t *testing.T) {
	var compose struct {
		Services map[string]yaml.Node `yaml:"services"`
	}
	if err := yaml.Unmarshal(read(t, "deploy", "compose.images.yaml"), &compose); err != nil {
		t.Fatal(err)
	}
	for _, component := range componentsBuilt(t) {
		if _, runs := compose.Services[component]; !runs {
			t.Errorf("deploy/compose.images.yaml does not say how %s runs in production", component)
		}
	}
}

func TestAnImageIsPublishedOnlyOnceTwoBuildersMadeItAlike(t *testing.T) {
	images := workflows(t)["images.yml"]
	var builders []string
	for name, job := range images.Jobs {
		if job.runs(makesImages) {
			builders = append(builders, name)
		}
	}
	if len(builders) != 2 {
		t.Fatalf("the images are built by %q, want two builders whose images are compared", builders)
	}
	slices.Sort(builders)
	first, second := builders[0], builders[1]
	if !images.after(second, first) && !images.after(first, second) {
		t.Errorf("neither of %q waits for the other, so nothing compares what they built", builders)
	}
}

func TestTheBuildersOfTheImagesRestoreNoCache(t *testing.T) {
	for name, job := range workflows(t)["images.yml"].Jobs {
		for _, step := range job.Steps {
			action, _, _ := strings.Cut(step.Uses, "@")
			sets := strings.HasPrefix(action, "actions/setup-") && step.With["cache"] != "false"
			if sets || strings.HasPrefix(action, "actions/cache") {
				t.Errorf("%s of images.yml restores through %s what another run cached, which could mislead both builders alike", name, action)
			}
		}
	}
}

func TestEveryCommandIsReleasedAsAnImage(t *testing.T) {
	components := componentsBuilt(t)
	slices.Sort(components)
	entries, err := os.ReadDir(filepath.Join(moduleRoot(t), "cmd"))
	if err != nil {
		t.Fatal(err)
	}
	var commands []string
	for _, entry := range entries {
		commands = append(commands, entry.Name())
	}
	if !slices.Equal(components, commands) {
		t.Errorf("the commands are %q and the images %q", commands, components)
	}
}
