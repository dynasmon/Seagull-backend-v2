package architecture_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	prometheusPath = "github.com/prometheus/client_golang/prometheus"
	collectorsPath = "github.com/prometheus/client_golang/prometheus/collectors"
	signalContract = "observability.md"
)

var (
	instrumentKinds = map[string]string{
		"NewCounter":      "counter",
		"NewCounterVec":   "counter",
		"NewCounterFunc":  "counter",
		"NewGauge":        "gauge",
		"NewGaugeVec":     "gauge",
		"NewGaugeFunc":    "gauge",
		"NewHistogram":    "histogram",
		"NewHistogramVec": "histogram",
		"NewSummary":      "summary",
		"NewSummaryVec":   "summary",
		"NewUntypedFunc":  "untyped",
	}
	runtimeCollectors = map[string]string{
		"NewGoCollector":      "go_*",
		"NewProcessCollector": "process_*",
	}
	identifierWords = []string{
		"address", "advisory", "agent", "alert", "asset", "certificate", "detection", "error", "event",
		"fingerprint", "finding", "host", "hostname", "id", "incident", "ip", "message", "package", "path",
		"query", "request", "serial", "session", "tenant", "token", "url", "user", "username", "uuid",
	}

	contractSection = regexp.MustCompile(`^## (.+)$`)
	contractHeading = regexp.MustCompile(`^### (.+)$`)
	contractLabel   = regexp.MustCompile("^\\| `([a-z_]+)` \\| (.+) \\|$")
	contractSignal  = regexp.MustCompile("^\\| `([a-z_*]+)` \\| ([a-z]+) \\| ([^|]*) \\| (.+) \\|$")
	contractCarries = regexp.MustCompile(`\]\(#([a-z0-9-]+)\)`)
	backticked      = regexp.MustCompile("`([^`]+)`")
)

type instrument struct {
	name    string
	kind    string
	labels  []string
	buckets []float64
	says    string
}

func (i instrument) String() string {
	if len(i.labels) == 0 {
		return fmt.Sprintf("%s (%s)", i.name, i.kind)
	}
	return fmt.Sprintf("%s (%s by %s)", i.name, i.kind, strings.Join(i.labels, ", "))
}

func (i instrument) same(other instrument) bool {
	return i.name == other.name && i.kind == other.kind && slices.Equal(sorted(i.labels), sorted(other.labels))
}

func sorted(values []string) []string {
	copied := slices.Clone(values)
	slices.Sort(copied)
	return copied
}

type function struct {
	where    string
	declares []instrument
	calls    []string
	names    []string
	logs     []loggedLine
}

type instrumentedSource struct {
	root        string
	constants   map[string]map[string]string
	functions   map[string]*function
	methods     []*function
	typeMethods map[string][]*function
	executables map[string][]string
	readiness   map[string][]string
	carried     map[string][]string
	refusals    []string
	logRefusals []string
}

func readInstrumentedSource(t *testing.T) *instrumentedSource {
	t.Helper()
	root := moduleRoot(t)
	files := token.NewFileSet()
	type parsed struct {
		directory string
		file      *ast.File
	}
	var sources []parsed
	read := &instrumentedSource{
		root:        root,
		constants:   map[string]map[string]string{},
		functions:   map[string]*function{},
		typeMethods: map[string][]*function{},
		executables: map[string][]string{},
		readiness:   map[string][]string{},
		carried:     map[string][]string{},
	}
	for _, tree := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, tree), func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() && entry.Name() == "testdata" {
				return filepath.SkipDir
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(files, path, nil, 0)
			if err != nil {
				return err
			}
			directory, err := filepath.Rel(root, filepath.Dir(path))
			if err != nil {
				return err
			}
			sources = append(sources, parsed{directory: filepath.ToSlash(directory), file: file})
			read.collectConstants(modulePath+"/"+filepath.ToSlash(directory), file)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, source := range sources {
		read.collectFunctions(files, source.directory, source.file)
	}
	if len(read.executables) == 0 {
		t.Fatal("no executable was read, so nothing was checked")
	}
	return read
}

func (s *instrumentedSource) collectConstants(path string, file *ast.File) {
	if s.constants[path] == nil {
		s.constants[path] = map[string]string{}
	}
	for _, declaration := range file.Decls {
		general, ok := declaration.(*ast.GenDecl)
		if !ok || general.Tok != token.CONST {
			continue
		}
		for _, spec := range general.Specs {
			value := spec.(*ast.ValueSpec)
			for index, name := range value.Names {
				if index >= len(value.Values) {
					continue
				}
				if literal, ok := value.Values[index].(*ast.BasicLit); ok && literal.Kind == token.STRING {
					s.constants[path][name.Name], _ = strconv.Unquote(literal.Value)
				}
			}
		}
	}
}

func (s *instrumentedSource) collectFunctions(files *token.FileSet, directory string, file *ast.File) {
	path := modulePath + "/" + directory
	imports := map[string]string{}
	for _, spec := range file.Imports {
		imported, _ := strconv.Unquote(spec.Path.Value)
		name := imported[strings.LastIndex(imported, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		imports[name] = imported
	}
	executable, isExecutable := strings.CutPrefix(directory, "cmd/")

	for _, declaration := range file.Decls {
		switch declared := declaration.(type) {
		case *ast.GenDecl:
			ast.Inspect(declared, func(node ast.Node) bool {
				if call, ok := node.(*ast.CallExpr); ok && s.constructs(call, imports) {
					s.refusals = append(s.refusals, fmt.Sprintf("%s holds an instrument as package state, and instruments are made once per process by the function that composes it", s.position(files, call.Pos())))
				}
				return true
			})
		case *ast.FuncDecl:
			if declared.Body == nil {
				continue
			}
			entry := &function{where: s.position(files, declared.Pos())}
			var pending []held
			registered := map[string]bool{}
			var stack []ast.Node
			ast.Inspect(declared.Body, func(node ast.Node) bool {
				if node == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				var parent ast.Node
				if len(stack) > 0 {
					parent = stack[len(stack)-1]
				}
				stack = append(stack, node)
				if call, ok := node.(*ast.CallExpr); ok {
					if made, ok := s.collectCall(files, path, imports, entry, call, executable, isExecutable); ok {
						made.handle, made.direct = holder(call, parent)
						pending = append(pending, made)
					}
					if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "MustRegister" {
						for _, argument := range call.Args {
							registered[lastName(argument)] = true
						}
					}
				}
				return true
			})
			for _, made := range pending {
				if !made.direct && (made.handle == "" || !registered[made.handle]) {
					s.refusals = append(s.refusals, fmt.Sprintf("%s declares %s and does not register it where it is declared, so no process can be seen to export it", made.where, made.instrument))
					continue
				}
				entry.declares = append(entry.declares, made.instrument)
			}
			s.collectLogs(files, path, imports, entry, declared)
			if declared.Recv != nil {
				entry.where = fmt.Sprintf("%s (method %s)", entry.where, declared.Name.Name)
				s.methods = append(s.methods, entry)
				if receiver := receiverType(declared.Recv); receiver != "" {
					s.typeMethods[path+"."+receiver] = append(s.typeMethods[path+"."+receiver], entry)
				}
				continue
			}
			key := path + "." + declared.Name.Name
			s.functions[key] = entry
			if isExecutable {
				s.executables[executable] = append(s.executables[executable], key)
			}
		}
	}
}

func (s *instrumentedSource) position(files *token.FileSet, at token.Pos) string {
	where := files.Position(at)
	relative, err := filepath.Rel(s.root, where.Filename)
	if err != nil {
		return where.String()
	}
	return fmt.Sprintf("%s:%d", filepath.ToSlash(relative), where.Line)
}

func (s *instrumentedSource) constructs(call *ast.CallExpr, imports map[string]string) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	owner, ok := selector.X.(*ast.Ident)
	if !ok {
		return false
	}
	switch imports[owner.Name] {
	case prometheusPath:
		return instrumentKinds[selector.Sel.Name] != "" || selector.Sel.Name == "NewDesc"
	case collectorsPath:
		return runtimeCollectors[selector.Sel.Name] != ""
	}
	return false
}

type held struct {
	instrument
	where  string
	handle string
	direct bool
}

func holder(call *ast.CallExpr, parent ast.Node) (string, bool) {
	switch holding := parent.(type) {
	case *ast.KeyValueExpr:
		return lastName(holding.Key), false
	case *ast.AssignStmt:
		for index, value := range holding.Rhs {
			if value == call && index < len(holding.Lhs) {
				return lastName(holding.Lhs[index]), false
			}
		}
	case *ast.ValueSpec:
		for index, value := range holding.Values {
			if value == call && index < len(holding.Names) {
				return holding.Names[index].Name, false
			}
		}
	case *ast.CallExpr:
		selector, ok := holding.Fun.(*ast.SelectorExpr)
		return "", ok && selector.Sel.Name == "MustRegister"
	}
	return "", false
}

func lastName(expression ast.Expr) string {
	switch named := expression.(type) {
	case *ast.Ident:
		return named.Name
	case *ast.SelectorExpr:
		return named.Sel.Name
	}
	return ""
}

func (s *instrumentedSource) collectCall(files *token.FileSet, path string, imports map[string]string, entry *function, call *ast.CallExpr, executable string, isExecutable bool) (held, bool) {
	switch target := call.Fun.(type) {
	case *ast.Ident:
		entry.calls = append(entry.calls, path+"."+target.Name)
	case *ast.SelectorExpr:
		if registered, ok := target.X.(*ast.CallExpr); ok && target.Sel.Name == "Register" && isExecutable && len(call.Args) > 0 {
			if health, ok := registered.Fun.(*ast.SelectorExpr); ok && health.Sel.Name == "Health" {
				name, constant := s.text(call.Args[0], path, imports)
				if !constant {
					s.refusals = append(s.refusals, fmt.Sprintf("%s names a readiness check by something other than a constant", s.position(files, call.Pos())))
				}
				s.readiness[executable] = append(s.readiness[executable], name)
			}
			return held{}, false
		}
		owner, ok := target.X.(*ast.Ident)
		if !ok {
			return held{}, false
		}
		where := s.position(files, call.Pos())
		imported := imports[owner.Name]
		switch {
		case imported == prometheusPath && target.Sel.Name == "NewDesc":
			s.refusals = append(s.refusals, fmt.Sprintf("%s describes a metric by hand, and only an instrument declared with literal options can be held to the contract", where))
		case imported == prometheusPath && instrumentKinds[target.Sel.Name] != "":
			declared, refusal := s.instrument(call, instrumentKinds[target.Sel.Name], strings.HasSuffix(target.Sel.Name, "Vec"), path, imports)
			if refusal != "" {
				s.refusals = append(s.refusals, fmt.Sprintf("%s declares an instrument whose %s", where, refusal))
				return held{}, false
			}
			return held{instrument: declared, where: where}, true
		case imported == collectorsPath && runtimeCollectors[target.Sel.Name] != "":
			return held{instrument: instrument{name: runtimeCollectors[target.Sel.Name], kind: "collector"}, where: where}, true
		case strings.HasPrefix(imported, modulePath+"/"):
			entry.calls = append(entry.calls, imported+"."+target.Sel.Name)
		}
	}
	return held{}, false
}

func (s *instrumentedSource) instrument(call *ast.CallExpr, kind string, vector bool, path string, imports map[string]string) (instrument, string) {
	if len(call.Args) == 0 {
		return instrument{}, "options are missing"
	}
	options, ok := call.Args[0].(*ast.CompositeLit)
	if !ok {
		return instrument{}, "options are not written where it is declared"
	}
	parts := map[string]string{}
	var buckets []float64
	for _, element := range options.Elts {
		field, ok := element.(*ast.KeyValueExpr)
		if !ok {
			return instrument{}, "options are not named"
		}
		key, _ := field.Key.(*ast.Ident)
		if key == nil {
			continue
		}
		switch key.Name {
		case "Namespace", "Subsystem", "Name":
			value, constant := s.text(field.Value, path, imports)
			if !constant {
				return instrument{}, strings.ToLower(key.Name) + " is not a constant"
			}
			parts[key.Name] = value
		case "ConstLabels":
			return instrument{}, "constant labels are not held to the contract"
		case "Buckets":
			bounds, written := bucketBounds(field.Value)
			if !written {
				return instrument{}, "buckets are not numbers written where it is declared"
			}
			buckets = bounds
		}
	}
	if kind == "histogram" && len(buckets) == 0 {
		return instrument{}, "buckets are not written where it is declared"
	}
	var name []string
	for _, part := range []string{parts["Namespace"], parts["Subsystem"], parts["Name"]} {
		if part != "" {
			name = append(name, part)
		}
	}
	if parts["Name"] == "" {
		return instrument{}, "name is empty"
	}
	declared := instrument{name: strings.Join(name, "_"), kind: kind, buckets: buckets}
	if !vector {
		return declared, ""
	}
	if len(call.Args) < 2 {
		return instrument{}, "labels are missing"
	}
	labels, ok := call.Args[1].(*ast.CompositeLit)
	if !ok {
		return instrument{}, "labels are not written where it is declared"
	}
	for _, element := range labels.Elts {
		label, constant := s.text(element, path, imports)
		if !constant {
			return instrument{}, "labels are not constants"
		}
		declared.labels = append(declared.labels, label)
	}
	return declared, ""
}

func bucketBounds(expression ast.Expr) ([]float64, bool) {
	listed, ok := expression.(*ast.CompositeLit)
	if !ok || len(listed.Elts) == 0 {
		return nil, false
	}
	bounds := make([]float64, 0, len(listed.Elts))
	for _, element := range listed.Elts {
		literal, ok := element.(*ast.BasicLit)
		if !ok || (literal.Kind != token.INT && literal.Kind != token.FLOAT) {
			return nil, false
		}
		bound, err := strconv.ParseFloat(literal.Value, 64)
		if err != nil {
			return nil, false
		}
		bounds = append(bounds, bound)
	}
	return bounds, true
}

func (s *instrumentedSource) text(expression ast.Expr, path string, imports map[string]string) (string, bool) {
	switch value := expression.(type) {
	case *ast.BasicLit:
		if value.Kind != token.STRING {
			return "", false
		}
		unquoted, err := strconv.Unquote(value.Value)
		return unquoted, err == nil
	case *ast.Ident:
		constant, ok := s.constants[path][value.Name]
		return constant, ok
	case *ast.SelectorExpr:
		owner, ok := value.X.(*ast.Ident)
		if !ok || imports[owner.Name] == "" {
			return "", false
		}
		constant, ok := s.constants[imports[owner.Name]][value.Sel.Name]
		return constant, ok
	}
	return "", false
}

func (s *instrumentedSource) reached(keys []string) []string {
	seen := map[string]bool{}
	var visit func(string)
	visit = func(key string) {
		if seen[key] || s.functions[key] == nil {
			return
		}
		seen[key] = true
		for _, called := range s.functions[key].calls {
			visit(called)
		}
	}
	for _, key := range keys {
		visit(key)
	}
	return slices.Sorted(maps.Keys(seen))
}

func (s *instrumentedSource) reach(keys []string) ([]instrument, []string) {
	found := map[string]instrument{}
	var conflicts []string
	for _, key := range s.reached(keys) {
		for _, declared := range s.functions[key].declares {
			if earlier, twice := found[declared.name]; twice && !earlier.same(declared) {
				conflicts = append(conflicts, fmt.Sprintf("%s is declared both as %s and as %s", declared.name, earlier, declared))
			}
			found[declared.name] = declared
		}
	}
	return slices.SortedFunc(maps.Values(found), func(a, b instrument) int { return strings.Compare(a.name, b.name) }), conflicts
}

type documentedService struct {
	carries   []string
	readiness []string
	signals   []instrument
	logs      []loggedEvent
	prose     []string
}

type signalDocument struct {
	labels    map[string]string
	fields    map[string]string
	sets      map[string][]instrument
	setLogs   map[string][]loggedEvent
	setTitles map[string]string
	services  map[string]*documentedService
	jobs      []string
	jobLogs   map[string][]loggedEvent
}

func slug(heading string) string {
	var built strings.Builder
	for _, character := range strings.ToLower(heading) {
		switch {
		case character >= 'a' && character <= 'z', character >= '0' && character <= '9', character == '-':
			built.WriteRune(character)
		case character == ' ':
			built.WriteRune('-')
		}
	}
	return built.String()
}

func readSignalDocument(t *testing.T) signalDocument {
	t.Helper()
	document := signalDocument{
		labels:    map[string]string{},
		fields:    map[string]string{},
		sets:      map[string][]instrument{},
		setLogs:   map[string][]loggedEvent{},
		setTitles: map[string]string{},
		services:  map[string]*documentedService{},
		jobLogs:   map[string][]loggedEvent{},
	}
	section, heading, logging := "", "", false
	for number, line := range strings.Split(string(read(t, "docs", signalContract)), "\n") {
		if found := contractSection.FindStringSubmatch(line); found != nil {
			section, heading, logging = found[1], "", false
			continue
		}
		if found := contractHeading.FindStringSubmatch(line); found != nil {
			heading, logging = found[1], false
			switch section {
			case "Shared signals":
				document.setTitles[slug(heading)] = heading
				heading = slug(heading)
				document.sets[heading] = nil
			case "Services":
				document.services[heading] = &documentedService{}
			case "Jobs":
				document.jobs = append(document.jobs, heading)
			}
			continue
		}
		if section == "Labels" {
			if found := contractLabel.FindStringSubmatch(line); found != nil {
				document.labels[found[1]] = strings.TrimSpace(found[2])
			}
			continue
		}
		if section == "Log lines" {
			if found := contractField.FindStringSubmatch(line); found != nil {
				document.fields[found[1]] = strings.TrimSpace(found[2])
			}
			continue
		}
		if heading == "" || (section != "Shared signals" && section != "Services" && section != "Jobs") {
			continue
		}
		if line == "Logs:" {
			logging = true
			continue
		}
		if logging {
			document.readLogRow(t, number, section, heading, line)
			continue
		}
		if section == "Jobs" {
			continue
		}
		if service := document.services[heading]; section == "Services" && !strings.HasPrefix(line, "|") && !strings.HasPrefix(line, "Carries ") {
			service.prose = append(service.prose, line)
		}
		if service := document.services[heading]; section == "Services" && strings.HasPrefix(line, "Carries ") {
			for _, anchor := range contractCarries.FindAllStringSubmatch(line, -1) {
				service.carries = append(service.carries, anchor[1])
			}
			continue
		}
		if service := document.services[heading]; section == "Services" && strings.HasPrefix(line, "Readiness: ") {
			for _, check := range backticked.FindAllStringSubmatch(line, -1) {
				service.readiness = append(service.readiness, check[1])
			}
			continue
		}
		found := contractSignal.FindStringSubmatch(line)
		if found == nil {
			if strings.HasPrefix(line, "| `") {
				t.Errorf("docs/%s:%d is a row that does not read as | `signal` | type | labels | meaning |", signalContract, number+1)
			}
			continue
		}
		declared := instrument{name: found[1], kind: found[2], says: strings.TrimSpace(found[4])}
		for _, label := range backticked.FindAllStringSubmatch(found[3], -1) {
			declared.labels = append(declared.labels, label[1])
		}
		if section == "Shared signals" {
			document.sets[heading] = append(document.sets[heading], declared)
		} else {
			document.services[heading].signals = append(document.services[heading].signals, declared)
		}
	}
	if len(document.services) == 0 || len(document.labels) == 0 {
		t.Fatalf("docs/%s declares no service or no label, so nothing was checked", signalContract)
	}
	return document
}

func (d signalDocument) declaredFor(t *testing.T, name string) []instrument {
	t.Helper()
	service := d.services[name]
	declared := slices.Clone(service.signals)
	for _, anchor := range service.carries {
		set, known := d.sets[anchor]
		if !known {
			t.Errorf("docs/%s: %s carries #%s, which is no set of shared signals", signalContract, name, anchor)
		}
		declared = append(declared, set...)
	}
	return declared
}

func TestEveryExecutableExportsTheSignalsItsContractDeclares(t *testing.T) {
	source := readInstrumentedSource(t)
	document := readSignalDocument(t)

	for executable, functions := range source.executables {
		exported, conflicts := source.reach(functions)
		for _, conflict := range conflicts {
			t.Errorf("cmd/%s: %s", executable, conflict)
		}
		_, isService := document.services[executable]
		isJob := slices.Contains(document.jobs, executable)
		switch {
		case len(exported) == 0 && !isJob:
			t.Errorf("cmd/%s exports nothing, and docs/%s does not list it among the jobs", executable, signalContract)
			continue
		case len(exported) == 0:
			continue
		case !isService:
			t.Errorf("cmd/%s exports %d signals, and docs/%s has no section for it under Services", executable, len(exported), signalContract)
			continue
		}

		declared := document.declaredFor(t, executable)
		for _, signal := range exported {
			at := slices.IndexFunc(declared, func(candidate instrument) bool { return candidate.name == signal.name })
			switch {
			case at < 0:
				t.Errorf("cmd/%s exports %s, and docs/%s does not declare it for %s", executable, signal, signalContract, executable)
			case !declared[at].same(signal):
				t.Errorf("cmd/%s exports %s, and docs/%s declares it as %s", executable, signal, signalContract, declared[at])
			}
		}
		for index, signal := range declared {
			if slices.ContainsFunc(declared[:index], func(earlier instrument) bool { return earlier.name == signal.name }) {
				t.Errorf("docs/%s declares %s twice for %s", signalContract, signal.name, executable)
			}
			if !slices.ContainsFunc(exported, func(candidate instrument) bool { return candidate.name == signal.name }) {
				t.Errorf("docs/%s declares %s for %s, and cmd/%s exports no such signal", signalContract, signal, executable, executable)
			}
		}

		checks := document.services[executable].readiness
		if !slices.Equal(sorted(source.readiness[executable]), sorted(checks)) {
			t.Errorf("cmd/%s reports the readiness checks %v, and docs/%s names %v", executable, sorted(source.readiness[executable]), signalContract, sorted(checks))
		}
	}

	for name := range document.services {
		if _, built := source.executables[name]; !built {
			t.Errorf("docs/%s has a section for %s, and there is no cmd/%s", signalContract, name, name)
		}
	}
	for _, name := range document.jobs {
		if _, built := source.executables[name]; !built {
			t.Errorf("docs/%s lists the job %s, and there is no cmd/%s", signalContract, name, name)
		}
	}
	for anchor := range document.sets {
		carried := false
		for _, service := range document.services {
			carried = carried || slices.Contains(service.carries, anchor)
		}
		if !carried {
			t.Errorf("docs/%s declares the shared signals #%s, and no service carries them", signalContract, anchor)
		}
	}
}

// What a process exports can only be read from its source if every instrument
// is declared with literal options, and registered, by a function the executable
// calls: a method, a package variable, a computed name or an instrument handed
// elsewhere to be registered would hide it from the contract.
func TestEveryInstrumentIsDeclaredWhereItsProcessIsComposed(t *testing.T) {
	source := readInstrumentedSource(t)
	for _, refusal := range source.refusals {
		t.Error(refusal)
	}

	var everything []string
	for executable := range source.executables {
		everything = append(everything, source.executables[executable]...)
	}
	reached := source.reached(everything)
	for key, entry := range source.functions {
		if _, found := slices.BinarySearch(reached, key); found {
			continue
		}
		for _, declared := range entry.declares {
			t.Errorf("%s declares %s, and no executable reaches %s", entry.where, declared, key)
		}
	}
	for _, method := range source.methods {
		for _, declared := range method.declares {
			t.Errorf("%s declares %s in a method, where no executable can be seen to create it", method.where, declared)
		}
		for _, called := range method.calls {
			if reached, _ := source.reach([]string{called}); len(reached) > 0 {
				t.Errorf("%s calls %s, which declares instruments, and only a function the executable calls may", method.where, called)
			}
		}
	}
}

func TestNoMetricIsLabelledByWhatThePlatformHoldsMoreOfAsItGrows(t *testing.T) {
	source := readInstrumentedSource(t)
	document := readSignalDocument(t)

	used := map[string]bool{}
	for _, entry := range source.functions {
		for _, declared := range entry.declares {
			for _, label := range declared.labels {
				used[label] = true
				if slices.ContainsFunc(strings.Split(label, "_"), func(word string) bool { return slices.Contains(identifierWords, word) }) {
					t.Errorf("%s labels %s by %s, an identifier the platform holds more of as it grows: it belongs in the record and the log line", entry.where, declared.name, label)
				}
				if document.labels[label] == "" {
					t.Errorf("%s labels %s by %s, and docs/%s does not say what bounds it", entry.where, declared.name, label, signalContract)
				}
			}
		}
	}
	for label := range document.labels {
		if !used[label] {
			t.Errorf("docs/%s bounds the label %s, and no metric carries it", signalContract, label)
		}
	}
	if len(used) == 0 {
		t.Fatal("no labelled instrument was read, so nothing was checked")
	}
}
