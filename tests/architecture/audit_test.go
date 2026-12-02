package architecture_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const auditWriter = "audit-writer"

// The card's separation, held where processes are composed: the one executable
// that writes the audit trail constructs its store, and no executable it audits
// can, so a component never holds what alters the record of what it did.
func TestOnlyTheAuditWriterConstructsWhatWritesTheAuditTrail(t *testing.T) {
	constructions := constructedBy(t)
	for executable, constructed := range constructions {
		if executable != auditWriter && slices.Contains(constructed, "clickhouse.NewAuditStore") {
			t.Errorf("cmd/%s constructs clickhouse.NewAuditStore, and only the audit writer writes the audit trail", executable)
		}
	}
	if !slices.Contains(constructions[auditWriter], "clickhouse.NewAuditStore") {
		t.Fatal("cmd/audit-writer constructs no audit store, so nothing was checked")
	}

	for _, listed := range packages(t) {
		name, executable := strings.CutPrefix(listed.path, modulePath+"/cmd/")
		if executable && name != auditWriter && slices.Contains(listed.imports, modulePath+"/internal/auditstore") {
			t.Errorf("cmd/%s imports internal/auditstore, which chains the trail it would be audited by", name)
		}
	}
}

func TestTheAuditWriterConstructsNothingButItsStoreAndItsStream(t *testing.T) {
	allowed := []string{
		"clickhouse.NewAuditStore",
		"broker.NewConsumer",
		"broker.NewConsumerMetrics",
		"broker.NewQuarantine",
		"broker.NewDenials",
	}
	constructed := constructedBy(t)[auditWriter]
	for _, one := range constructed {
		if (strings.HasPrefix(one, "clickhouse.") || strings.HasPrefix(one, "broker.") || strings.HasPrefix(one, "postgres.")) &&
			!slices.Contains(allowed, one) {
			t.Errorf("cmd/audit-writer constructs %s, and it writes no store but the trail and produces to no stream but its quarantine", one)
		}
	}
}

// The key that seals the trail is held where the trail is written and nowhere
// else: one executable reads it, and one capability signs with it, so nothing a
// component audited by the trail runs can sign for it.
func TestOnlyTheAuditWriterHoldsTheKeyThatSealsTheTrail(t *testing.T) {
	held := map[string]string{
		"ParseSigningKey": "cmd/audit-writer",
		"Seal":            "internal/auditstore",
	}
	used := map[string]int{}
	root := moduleRoot(t)
	for _, tree := range []string{"cmd", "internal", "tools"} {
		err := filepath.WalkDir(filepath.Join(root, tree), func(path string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			name := ""
			for _, imported := range file.Imports {
				if strings.Trim(imported.Path.Value, `"`) != modulePath+"/internal/audit" {
					continue
				}
				name = "audit"
				if imported.Name != nil {
					name = imported.Name.Name
				}
			}
			if name == "" {
				return nil
			}
			directory, _ := filepath.Rel(root, filepath.Dir(path))
			ast.Inspect(file, func(node ast.Node) bool {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				owner, ok := selector.X.(*ast.Ident)
				allowed, guarded := held[selector.Sel.Name]
				if !ok || owner.Name != name || !guarded {
					return true
				}
				used[selector.Sel.Name]++
				if filepath.ToSlash(directory) != allowed {
					t.Errorf("%s calls audit.%s, and only %s may", filepath.ToSlash(directory), selector.Sel.Name, allowed)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for call := range held {
		if used[call] == 0 {
			t.Errorf("nothing calls audit.%s, so nothing was checked", call)
		}
	}
}

func constructedBy(t *testing.T) map[string][]string {
	t.Helper()
	root := filepath.Join(moduleRoot(t), "cmd")
	executables, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	constructed := map[string][]string{}
	for _, executable := range executables {
		if !executable.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(root, executable.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range files {
			if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, executable.Name(), entry.Name()), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(node ast.Node) bool {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok || !strings.HasPrefix(selector.Sel.Name, "New") {
					return true
				}
				if owner, ok := selector.X.(*ast.Ident); ok {
					constructed[executable.Name()] = append(constructed[executable.Name()], owner.Name+"."+selector.Sel.Name)
				}
				return true
			})
		}
	}
	return constructed
}

// The reference deployment mounts the directory holding the key that seals the
// trail into the audit writer alone, and hands the read plane, which verifies
// the trail, the public half and nothing beside it.
func TestTheKeyThatSealsTheTrailIsMountedIntoTheAuditWriterAlone(t *testing.T) {
	const signing = "../.local/audit-signing"
	var compose struct {
		Services map[string]struct {
			Environment map[string]string `yaml:"environment"`
			Volumes     []string          `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(read(t, "deploy", "compose.yaml"), &compose); err != nil {
		t.Fatalf("compose.yaml: %v", err)
	}
	for name, service := range compose.Services {
		var mounted []string
		for _, volume := range service.Volumes {
			if strings.HasPrefix(volume, signing) {
				mounted = append(mounted, volume)
			}
		}
		var wanted []string
		switch name {
		case auditWriter:
			wanted = []string{signing + ":/run/audit:ro"}
		case "query-api":
			wanted = []string{signing + "/public-key.pem:/run/audit/public-key.pem:ro"}
			if service.Environment["SEAGULL_QUERY_API_AUDIT_PUBLIC_KEY"] != "/run/audit/public-key.pem" {
				t.Errorf("query-api does not verify the trail with the public key it mounts")
			}
		}
		if !slices.Equal(mounted, wanted) {
			t.Errorf("%s mounts %v of the audit signing directory, want %v", name, mounted, wanted)
		}
	}
}
