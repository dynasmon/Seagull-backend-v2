package architecture_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var makesImages = regexp.MustCompile(`(?m)^\s*make (?:-C \S+ )?images\b`)

func (w workflow) after(job, before string) bool {
	for _, needed := range w.Jobs[job].Needs {
		if needed == before || w.after(needed, before) {
			return true
		}
	}
	return false
}

func (j workflowJob) runs(command *regexp.Regexp) bool {
	for _, step := range j.Steps {
		if command.MatchString(step.Run) {
			return true
		}
	}
	return false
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

func TestEveryCommandIsReleasedAsAnImage(t *testing.T) {
	built := builtComponents.FindSubmatch(read(t, "Makefile"))
	if built == nil {
		t.Fatal("the Makefile declares no COMPONENTS")
	}
	components := strings.Fields(string(built[1]))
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
