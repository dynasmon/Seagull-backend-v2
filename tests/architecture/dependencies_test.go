package architecture_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const modulePath = "github.com/dynasmon/Seagull-backend-v2"

type layer string

const (
	platform    layer = "platform"
	domain      layer = "domain"
	capability  layer = "capability"
	adapter     layer = "adapter"
	development layer = "development"
	tool        layer = "tool"
	executable  layer = "executable"
	suite       layer = "suite"
)

// Every package this module owns is named here, and TestEveryPackageIsClassified
// refuses one that is not, so a capability added tomorrow is governed by the
// rules below instead of by nothing. The longest matching prefix wins.
var layers = map[string]layer{
	"cmd":                        executable,
	"internal/advisoryfeed":      capability,
	"internal/advisorystore":     capability,
	"internal/agent":             domain,
	"internal/agentfinding":      domain,
	"internal/agentfindingstore": capability,
	"internal/agentidentity":     domain,
	"internal/agentpolicy":       domain,
	"internal/agentstatus":       domain,
	"internal/agentupdate":       domain,
	"internal/alert":             domain,
	"internal/alertfile":         adapter,
	"internal/alertstore":        capability,
	"internal/assessment":        domain,
	"internal/assessmentstore":   capability,
	"internal/audit":             domain,
	"internal/auditstore":        capability,
	"internal/analysis":          capability,
	"internal/authz":             domain,
	"internal/broker":            adapter,
	"internal/clickhouse":        adapter,
	"internal/control":           capability,
	"internal/detection":         domain,
	"internal/detectionstate":    domain,
	"internal/detectionstore":    capability,
	"internal/devpki":            development,
	"internal/disposition":       domain,
	"internal/enrollment":        domain,
	"internal/event":             domain,
	"internal/eventstore":        capability,
	"internal/finding":           domain,
	"internal/findingstore":      capability,
	"internal/fleetjudge":        capability,
	"internal/hunt":              capability,
	"internal/incident":          domain,
	"internal/ingest":            capability,
	"internal/inventory":         domain,
	"internal/inventorystore":    capability,
	"internal/listening":         domain,
	"internal/matching":          capability,
	"internal/osv":               adapter,
	"internal/pki":               domain,
	"internal/platform":          platform,
	"internal/policyfile":        adapter,
	"internal/postgres":          adapter,
	"internal/protocol":          domain,
	"internal/rulefile":          adapter,
	"internal/ruleset":           capability,
	"internal/sigma":             adapter,
	"internal/statusstore":       capability,
	"internal/vulnerability":     domain,
	"tests":                      suite,
	"tools":                      tool,
}

// What each layer may name among the packages this module owns, on top of its
// own subtree. Absence is a refusal: a capability may not name another
// capability, an adapter may not name another adapter, nothing may name an
// executable, and no process that ships may name development material.
var mayImport = map[layer][]layer{
	platform:    {platform},
	domain:      {domain},
	capability:  {domain, platform},
	adapter:     {domain, platform, capability},
	development: {development},
	tool:        {domain, platform, capability, adapter, development},
	executable:  {domain, platform, capability, adapter},
	suite:       {domain, platform, capability, adapter, development},
}

var named = map[layer]string{
	platform:    "only a capability, an adapter or an executable may name the platform",
	domain:      "the domain is named by capabilities, adapters and executables, never by the platform",
	capability:  "a capability is named by an adapter or an executable; two capabilities reach each other over the backbone",
	adapter:     "an adapter is named by an executable, which is where an implementation is chosen",
	development: "development material is named by tools and tests, never by a process that ships",
	tool:        "a tool is a program, not a library",
	executable:  "an executable is an entry point, not a library",
	suite:       "a suite verifies the tree and is not part of it",
}

type restriction struct {
	prefixes []string
	because  string
}

// Infrastructure a layer may not name outside this module. The platform is
// infrastructure and an adapter exists to hold a client, so neither is listed.
var outside = map[layer]restriction{
	domain: {
		prefixes: []string{
			"net/http",
			"database/sql",
			"github.com/ClickHouse",
			"github.com/jackc",
			"github.com/prometheus/client_golang",
			"github.com/twmb/franz-go",
		},
		because: "a domain states what something is and needs nothing that runs to state it",
	},
	capability: {
		prefixes: []string{"database/sql", "github.com/ClickHouse", "github.com/jackc", "github.com/twmb/franz-go"},
		because:  "a capability describes what it needs; the adapter holding a client is chosen by an executable",
	},
	executable: {
		prefixes: []string{"database/sql", "github.com/ClickHouse", "github.com/jackc", "github.com/twmb/franz-go"},
		because:  "an executable chooses an adapter; it does not open a connection itself",
	},
}

// A rule that belongs to one package rather than to its layer, because ingest
// is a transport and a rule about capabilities would refuse it too.
var within = map[string]restriction{
	"cmd/advisory-importer": {
		prefixes: []string{
			modulePath + "/internal/clickhouse",
			modulePath + "/internal/postgres",
			modulePath + "/internal/inventory",
			modulePath + "/internal/inventorystore",
		},
		because: "the one process that reads the internet holds no store and names no asset: what a feed says reaches the platform as a validated advisory on the backbone and by no other way",
	},
	"cmd/vulnerability-matcher": {
		prefixes: []string{
			"net/http",
			modulePath + "/internal/platform/httpx",
			modulePath + "/internal/advisoryfeed",
			modulePath + "/internal/osv",
			modulePath + "/internal/inventorystore",
			modulePath + "/internal/advisorystore",
			modulePath + "/internal/findingstore",
			modulePath + "/internal/postgres",
			modulePath + "/internal/alert",
		},
		because: "the matcher reads the backbone and the analytical store and nothing else: no feed and no transport of its own, no capability that writes a store, and no alert",
	},
	"internal/advisoryfeed": {
		prefixes: []string{
			"net/http",
			modulePath + "/internal/platform/httpx",
			modulePath + "/internal/platform/tlsx",
			modulePath + "/internal/inventory",
		},
		because: "following a feed has no transport of its own and no reach into what the platform knows about an asset, so a feed that fails or lies cannot touch the inventory",
	},
	"internal/advisorystore": {
		prefixes: []string{
			"net/http",
			modulePath + "/internal/platform/httpx",
			modulePath + "/internal/platform/tlsx",
		},
		because: "what a stored advisory is has no transport of its own: this half is reached from the backbone",
	},
	"internal/matching": {
		prefixes: []string{
			"net/http",
			modulePath + "/internal/platform/httpx",
			modulePath + "/internal/platform/tlsx",
			modulePath + "/internal/alert",
			modulePath + "/internal/disposition",
		},
		because: "deciding what is vulnerable has no transport of its own, never raises an alert and never reads what a person decided about it: this half is reached from the backbone and its stores",
	},
	"internal/osv": {
		prefixes: []string{
			"database/sql",
			modulePath + "/internal/inventory",
			modulePath + "/internal/inventorystore",
		},
		because: "an OSV record describes software and never an asset, and the only thing this adapter reaches is the export it reads",
	},
	"internal/analysis": {
		prefixes: []string{
			"net/http",
			modulePath + "/internal/platform/httpx",
			modulePath + "/internal/platform/tlsx",
		},
		because: "what analysing an event means has no transport of its own: this half is reached from the backbone",
	},
	"internal/broker": {
		prefixes: []string{
			modulePath + "/internal/analysis",
			modulePath + "/internal/ruleset",
		},
		because: "how far a reader must read back to rebuild what it remembers is a property of the rules it runs, and the backbone is handed the answer rather than working it out",
	},
	"internal/ingest": {
		prefixes: []string{
			modulePath + "/internal/agent",
			modulePath + "/internal/postgres",
		},
		because: "whether the platform still honours an agent is decided in the control plane and handed to the gateway as an answer; an ingest path that could reach the registry would be an ingest path that reads a store per batch",
	},
	"internal/alert": {
		prefixes: []string{modulePath + "/internal/incident"},
		because:  "an alert is one detection somebody owns and an incident is a story several events tell; they share a plane and a store, and neither is defined in terms of the other",
	},
	"internal/incident": {
		prefixes: []string{modulePath + "/internal/alert"},
		because:  "an incident is a story several events tell and an alert is one detection somebody owns; they share a plane and a store, and neither is defined in terms of the other",
	},
	"internal/alertstore": {
		prefixes: []string{
			"net/http",
			modulePath + "/internal/platform/httpx",
			modulePath + "/internal/platform/tlsx",
		},
		because: "what putting a detection in front of a person means has no transport of its own: this half is reached from the backbone",
	},
	"internal/auditstore": {
		prefixes: []string{
			"net/http",
			modulePath + "/internal/platform/httpx",
			modulePath + "/internal/platform/tlsx",
		},
		because: "chaining the audit trail has no transport of its own: this half is reached from the backbone, and nothing a component audited could call reaches it",
	},
	"internal/detectionstore": {
		prefixes: []string{
			"net/http",
			modulePath + "/internal/platform/httpx",
			modulePath + "/internal/platform/tlsx",
		},
		because: "what a stored detection is has no transport of its own: this half is reached from the backbone",
	},
	"internal/eventstore": {
		prefixes: []string{
			"net/http",
			modulePath + "/internal/platform/httpx",
			modulePath + "/internal/platform/tlsx",
		},
		because: "what a stored event is has no transport of its own: this half is reached from the backbone",
	},
	"internal/finding": {
		prefixes: []string{modulePath + "/internal/alert", modulePath + "/internal/disposition"},
		because:  "a finding is what the platform decided about a package an asset holds and an alert is a detection somebody owns: a person answers a finding with a disposition kept beside it, the platform decides a finding without reading one, and a finding never becomes an alert",
	},
	"internal/findingstore": {
		prefixes: []string{
			"net/http",
			modulePath + "/internal/platform/httpx",
			modulePath + "/internal/platform/tlsx",
			modulePath + "/internal/alert",
			modulePath + "/internal/disposition",
		},
		because: "what a stored finding is has no transport of its own, is never an alert and is never changed by a disposition: this half is reached from the backbone",
	},
	"internal/inventorystore": {
		prefixes: []string{
			"net/http",
			modulePath + "/internal/platform/httpx",
			modulePath + "/internal/platform/tlsx",
		},
		because: "what an asset currently has has no transport of its own: this half is reached from the backbone",
	},
	"internal/alertfile": {
		prefixes: []string{"net/http", "os", "database/sql"},
		because:  "an alerting document is a document, and where it is read from is chosen by an executable",
	},
	"internal/policyfile": {
		prefixes: []string{"net/http", "os", "database/sql"},
		because:  "a policy is a document, and where authorisation is read from is chosen by an executable",
	},
	"internal/rulefile": {
		prefixes: []string{"net/http", "os", "database/sql"},
		because:  "a rule file is a document, and where rules are read from is chosen by an executable",
	},
	"internal/ruleset": {
		prefixes: []string{
			"net/http",
			"os",
			"io/fs",
			modulePath + "/internal/platform/httpx",
			modulePath + "/internal/platform/tlsx",
		},
		because: "a registry holds compiled rules and reads none: where a ruleset comes from is a source's business",
	},
	"internal/sigma": {
		prefixes: []string{"net/http", "os", "database/sql"},
		because:  "a Sigma rule is a document, and where a catalogue is read from is chosen by a tool",
	},
}

type pkg struct {
	path    string
	imports []string
}

func packages(t *testing.T) []pkg {
	t.Helper()

	command := exec.Command("go", "list", "-tags", "integration", "-f", "{{.ImportPath}}|{{join .Imports \",\"}}", "./...")
	command.Dir = moduleRoot(t)

	var refusal bytes.Buffer
	command.Stderr = &refusal
	output, err := command.Output()
	if err != nil {
		t.Fatalf("list packages: %v\n%s", err, strings.TrimSpace(refusal.String()))
	}

	var listed []pkg
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		path, imports, _ := strings.Cut(line, "|")
		entry := pkg{path: path}
		for _, name := range strings.Split(imports, ",") {
			if name != "" {
				entry.imports = append(entry.imports, name)
			}
		}
		listed = append(listed, entry)
	}
	if len(listed) == 0 {
		t.Fatal("no packages were listed")
	}
	return listed
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	return root
}

func owned(importPath string) (string, bool) {
	if !strings.HasPrefix(importPath, modulePath+"/") {
		return "", false
	}
	return strings.TrimPrefix(importPath, modulePath+"/"), true
}

func classify(name string) (string, layer, bool) {
	longest := ""
	for prefix := range layers {
		if name != prefix && !strings.HasPrefix(name, prefix+"/") {
			continue
		}
		if len(prefix) > len(longest) {
			longest = prefix
		}
	}
	if longest == "" {
		return "", "", false
	}
	return longest, layers[longest], true
}

func permits(from, to layer) bool {
	for _, allowed := range mayImport[from] {
		if allowed == to {
			return true
		}
	}
	return false
}

func TestEveryPackageIsClassified(t *testing.T) {
	for _, entry := range packages(t) {
		name, ours := owned(entry.path)
		if !ours {
			t.Errorf("%s is listed by this module but is not part of it", entry.path)
			continue
		}
		if _, _, known := classify(name); !known {
			t.Errorf("%s has no layer: name it in tests/architecture so the dependency rules reach it", name)
		}
	}
}

func TestDependenciesFollowTheLayers(t *testing.T) {
	for _, entry := range packages(t) {
		name, ours := owned(entry.path)
		if !ours {
			continue
		}
		root, from, known := classify(name)
		if !known {
			continue
		}
		for _, imported := range entry.imports {
			target, ours := owned(imported)
			if !ours {
				continue
			}
			branch, to, known := classify(target)
			if !known || branch == root || permits(from, to) {
				continue
			}
			t.Errorf("%s (%s) imports %s (%s): %s", name, from, target, to, named[to])
		}
	}
}

func TestNoPackageNamesInfrastructureItMustNotKnow(t *testing.T) {
	for _, entry := range packages(t) {
		name, ours := owned(entry.path)
		if !ours {
			continue
		}
		_, from, known := classify(name)
		if !known {
			continue
		}
		refused := []restriction{outside[from]}
		if own, declared := within[name]; declared {
			refused = append(refused, own)
		}
		for _, imported := range entry.imports {
			for _, rule := range refused {
				for _, prefix := range rule.prefixes {
					if imported == prefix || strings.HasPrefix(imported, prefix+"/") {
						t.Errorf("%s (%s) imports %s: %s", name, from, imported, rule.because)
					}
				}
			}
		}
	}
}

func TestNoPackageWithoutOwnership(t *testing.T) {
	unowned := map[string]struct{}{
		"utils": {}, "util": {}, "helpers": {}, "helper": {},
		"common": {}, "misc": {}, "shared": {}, "base": {}, "core": {},
	}

	root := moduleRoot(t)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		name := entry.Name()
		if name == ".git" || name == ".local" || name == "node_modules" {
			return filepath.SkipDir
		}
		if _, banned := unowned[name]; banned {
			relative, _ := filepath.Rel(root, path)
			t.Errorf("%s is a package without an owner: name it after what it is responsible for", relative)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the tree: %v", err)
	}
}
