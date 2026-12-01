package architecture_test

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
)

const (
	storeAdministrator = "store-migrator"
	storePrincipals    = "../.local/store-principals"
)

var (
	storeComponents      = regexp.MustCompile(`(?m)^STORE_COMPONENTS := (.+)$`)
	loadsItsOwnStoreUser = regexp.MustCompile(`clickhouse\.LoadConfig\("SEAGULL_[A-Z_]+", parser, serviceName\)`)
)

func storeGranted() map[string]bool {
	granted := map[string]bool{}
	for _, grant := range clickhouse.Grants() {
		granted[string(grant.Component)] = true
	}
	return granted
}

func TestEveryComponentThatReachesTheStoreIsGrantedAsItself(t *testing.T) {
	makefile := read(t, "Makefile")
	built := builtComponents.FindSubmatch(makefile)
	if built == nil {
		t.Fatal("the Makefile declares no COMPONENTS")
	}
	components := strings.Fields(string(built[1]))

	reaching := map[string]bool{}
	for _, listed := range packages(t) {
		name, executable := strings.CutPrefix(listed.path, modulePath+"/cmd/")
		if executable && slices.Contains(listed.imports, modulePath+"/internal/clickhouse") {
			reaching[path.Base(name)] = true
		}
	}

	granted := storeGranted()
	for component := range granted {
		switch {
		case !slices.Contains(components, component):
			t.Errorf("%s is granted on the store and the Makefile builds no component of that name", component)
		case !reaching[component]:
			t.Errorf("%s is granted on the store and never reaches it", component)
		case !loadsItsOwnStoreUser.Match(read(t, "cmd", component, "config.go")):
			t.Errorf("cmd/%s does not reach the store under its own name, and its grant is made for that name", component)
		}
	}
	for component := range reaching {
		switch {
		case component == storeAdministrator && granted[component]:
			t.Errorf("%s administers the store and holds no grant of its own", component)
		case component != storeAdministrator && !granted[component]:
			t.Errorf("cmd/%s reaches the store and is granted nothing there, so the store would refuse it everything", component)
		}
	}

	listed := storeComponents.FindSubmatch(makefile)
	if listed == nil {
		t.Fatal("the Makefile declares no STORE_COMPONENTS, so make up makes no store password")
	}
	passworded := strings.Fields(string(listed[1]))
	slices.Sort(passworded)
	if want := slices.Sorted(func(yield func(string) bool) {
		for component := range granted {
			if !yield(component) {
				return
			}
		}
	}); !slices.Equal(passworded, want) {
		t.Errorf("make up makes store passwords for %v, and the store grants %v", passworded, want)
	}
}

// The reference deployment hands each component its own password and nothing
// else, and the directory holding them all to the migrator alone: no process the
// trail audits holds a credential that could change it.
func TestEveryComponentReachesTheStoreWithItsOwnPasswordAlone(t *testing.T) {
	var compose struct {
		Services map[string]struct {
			Environment map[string]string `yaml:"environment"`
			Volumes     []string          `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(read(t, "deploy", "compose.yaml"), &compose); err != nil {
		t.Fatalf("compose.yaml: %v", err)
	}

	granted := storeGranted()
	for name, service := range compose.Services {
		var prefixes []string
		for key, value := range service.Environment {
			if prefix, store := strings.CutSuffix(key, "_STORE_ADDRESS"); store && value == "clickhouse:9000" {
				prefixes = append(prefixes, prefix+"_STORE")
			}
		}
		var mounted []string
		for _, volume := range service.Volumes {
			if strings.HasPrefix(volume, storePrincipals) {
				mounted = append(mounted, volume)
			}
		}

		switch {
		case name == storeAdministrator:
			if service.Environment["SEAGULL_STORE_PRINCIPALS_DIR"] != "/run/store-principals" ||
				!slices.Equal(mounted, []string{storePrincipals + ":/run/store-principals:ro"}) {
				t.Errorf("%s is not handed every component's password: %v", name, mounted)
			}
		case len(prefixes) == 0:
			if len(mounted) > 0 {
				t.Errorf("%s reaches no store and mounts %v", name, mounted)
			}
		case !granted[name]:
			t.Errorf("%s reaches the store and is granted nothing there", name)
		default:
			delete(granted, name)
			if !slices.Equal(mounted, []string{storePrincipals + "/" + name + ":/run/store/password:ro"}) {
				t.Errorf("%s mounts %v, and it holds its own password and nobody else's", name, mounted)
			}
			for _, prefix := range prefixes {
				if service.Environment[prefix+"_PASSWORD_FILE"] != "/run/store/password" {
					t.Errorf("%s does not read its password from the file it mounts", name)
				}
				for _, given := range []string{prefix + "_PASSWORD", prefix + "_USER"} {
					if value, set := service.Environment[given]; set {
						t.Errorf("%s is given %s=%s, and it reaches the store as itself with its own password", name, given, value)
					}
				}
			}
		}
	}
	for component := range granted {
		t.Errorf("%s is granted on the store and the stack runs no service of that name", component)
	}
}
