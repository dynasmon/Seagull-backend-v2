package architecture_test

import (
	"fmt"
	"go/ast"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	slogPath        = "log/slog"
	platformLogPath = modulePath + "/internal/platform/log"
)

var (
	logMethods = map[string]string{
		"Debug": "debug", "Info": "info", "Warn": "warn", "Error": "error",
		"DebugContext": "debug", "InfoContext": "info", "WarnContext": "warn", "ErrorContext": "error",
		"Log": "", "LogAttrs": "",
	}
	slogLevels    = map[string]string{"LevelDebug": "debug", "LevelInfo": "info", "LevelWarn": "warn", "LevelError": "error"}
	levelOrder    = []string{"debug", "info", "warn", "error"}
	handlerFields = []string{"level", "msg", "source", "time"}

	eventName   = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)
	fieldName   = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*(\.\*)?$`)
	placeholder = regexp.MustCompile(`<[a-z_-]+>`)

	contractEvent = regexp.MustCompile("^\\| `([a-z0-9_]+)` \\| ([a-z, ]+) \\| ([^|]*) \\| (.+) \\|$")
	contractField = regexp.MustCompile("^\\| `([a-z0-9_]+)` \\| ([^|]+) \\| (.+) \\|$")
)

type loggedLine struct {
	event  string
	levels []string
	fields []string
	where  string
}

type loggedEvent struct {
	name   string
	levels []string
	fields []string
	wheres []string
}

func (e loggedEvent) String() string {
	fields := "no field"
	if len(e.fields) > 0 {
		fields = strings.Join(e.fields, ", ")
	}
	return fmt.Sprintf("%s (%s: %s)", e.name, strings.Join(e.levels, ", "), fields)
}

func (e loggedEvent) same(other loggedEvent) bool {
	return e.name == other.name && slices.Equal(e.levels, other.levels) && slices.Equal(e.fields, other.fields)
}

func severity(level string) int { return slices.Index(levelOrder, level) }

func canonical(event loggedEvent) loggedEvent {
	event.levels = slices.Compact(slices.SortedFunc(slices.Values(event.levels), func(a, b string) int { return severity(a) - severity(b) }))
	event.fields = slices.Compact(slices.Sorted(slices.Values(event.fields)))
	return event
}

func eventsOf(lines []loggedLine) map[string]loggedEvent {
	events := map[string]loggedEvent{}
	for _, line := range lines {
		event := events[line.event]
		event.name = line.event
		event.levels = append(event.levels, line.levels...)
		event.fields = append(event.fields, line.fields...)
		event.wheres = append(event.wheres, line.where)
		events[line.event] = canonical(event)
	}
	return events
}

// What an executable logs is read like what it exports, from the functions it
// calls, and also from the methods of every type a function it reaches names,
// since a log line is written where the work is done and the work is done by
// the values a process builds.
func (s *instrumentedSource) reachedLines(keys []string) []loggedLine {
	visited := map[*function]bool{}
	named := map[string]bool{}
	var lines []loggedLine
	var visit func(*function)
	visit = func(entry *function) {
		if entry == nil || visited[entry] {
			return
		}
		visited[entry] = true
		lines = append(lines, entry.logs...)
		for _, called := range entry.calls {
			visit(s.functions[called])
		}
		for _, name := range entry.names {
			visit(s.functions[name])
			if !named[name] {
				named[name] = true
				for _, method := range s.typeMethods[name] {
					visit(method)
				}
			}
		}
	}
	for _, key := range keys {
		visit(s.functions[key])
	}
	return lines
}

func receiverType(receiver *ast.FieldList) string {
	expression := receiver.List[0].Type
	for {
		switch unwrapped := expression.(type) {
		case *ast.StarExpr:
			expression = unwrapped.X
		case *ast.IndexExpr:
			expression = unwrapped.X
		case *ast.IndexListExpr:
			expression = unwrapped.X
		case *ast.Ident:
			return unwrapped.Name
		default:
			return ""
		}
	}
}

func (s *instrumentedSource) collectLogs(files *token.FileSet, path string, imports map[string]string, entry *function, declaration *ast.FuncDecl) {
	names := map[string]bool{}
	selected := map[*ast.Ident]bool{}
	ast.Inspect(declaration.Body, func(node ast.Node) bool {
		switch found := node.(type) {
		case *ast.SelectorExpr:
			selected[found.Sel] = true
			if owner, ok := found.X.(*ast.Ident); ok && strings.HasPrefix(imports[owner.Name], modulePath+"/") {
				names[imports[owner.Name]+"."+found.Sel.Name] = true
			}
		case *ast.Ident:
			if !selected[found] {
				names[path+"."+found.Name] = true
			}
		case *ast.CallExpr:
			s.collectLogCall(files, path, imports, entry, declaration.Body, found)
		}
		return true
	})
	entry.names = slices.Sorted(maps.Keys(names))
}

func (s *instrumentedSource) collectLogCall(files *token.FileSet, path string, imports map[string]string, entry *function, body *ast.BlockStmt, call *ast.CallExpr) {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	where := s.position(files, call.Pos())
	method := selector.Sel.Name
	level, isLog := logMethods[method]
	if owner, ok := selector.X.(*ast.Ident); ok && imports[owner.Name] != "" {
		switch {
		case imports[owner.Name] == slogPath && isLog:
			s.logRefusals = append(s.logRefusals, fmt.Sprintf("%s logs through slog's default logger, which names no process", where))
		case imports[owner.Name] == platformLogPath && method == "With" && len(call.Args) > 0:
			s.collectWith(where, path, imports, body, call.Args[1:], call.Ellipsis.IsValid())
		}
		return
	}
	if method == "With" {
		s.collectWith(where, path, imports, body, call.Args, call.Ellipsis.IsValid())
		return
	}
	at := 0
	switch {
	case !isLog:
		return
	case strings.HasSuffix(method, "Context"):
		at = 1
	case level == "":
		at = 2
	}
	if len(call.Args) <= at {
		return
	}
	event, constant := s.text(call.Args[at], path, imports)
	switch {
	case !constant:
		s.logRefusals = append(s.logRefusals, fmt.Sprintf("%s names the event it logs by something other than a constant", where))
		return
	case !eventName.MatchString(event):
		s.logRefusals = append(s.logRefusals, fmt.Sprintf("%s logs %q, which is not a snake_case event name", where, event))
		return
	}
	line := loggedLine{event: event, where: where, levels: []string{level}}
	if level == "" {
		levels, resolved := levelsOf(call.Args[1], imports, body)
		if !resolved {
			s.logRefusals = append(s.logRefusals, fmt.Sprintf("%s logs %s at a level that cannot be read where it is written", where, event))
			return
		}
		line.levels = levels
	}
	fields, refusal := s.fieldsOf(call.Args[at+1:], call.Ellipsis.IsValid(), path, imports, body)
	if refusal != "" {
		s.logRefusals = append(s.logRefusals, fmt.Sprintf("%s logs %s with %s", where, event, refusal))
		return
	}
	line.fields = fields
	entry.logs = append(entry.logs, line)
}

func (s *instrumentedSource) collectWith(where, path string, imports map[string]string, body *ast.BlockStmt, arguments []ast.Expr, spread bool) {
	fields, refusal := s.fieldsOf(arguments, spread, path, imports, body)
	if refusal != "" {
		if path != platformLogPath {
			s.logRefusals = append(s.logRefusals, fmt.Sprintf("%s gives a logger %s", where, refusal))
		}
		return
	}
	for _, field := range fields {
		s.carried[field] = append(s.carried[field], where)
	}
}

func levelsOf(expression ast.Expr, imports map[string]string, body *ast.BlockStmt) ([]string, bool) {
	named := func(value ast.Expr) (string, bool) {
		selector, ok := value.(*ast.SelectorExpr)
		if !ok {
			return "", false
		}
		owner, ok := selector.X.(*ast.Ident)
		if !ok || imports[owner.Name] != slogPath || slogLevels[selector.Sel.Name] == "" {
			return "", false
		}
		return slogLevels[selector.Sel.Name], true
	}
	if level, ok := named(expression); ok {
		return []string{level}, true
	}
	variable, ok := expression.(*ast.Ident)
	if !ok {
		return nil, false
	}
	values, assigned := assignedTo(body, variable.Name)
	var levels []string
	for _, value := range values {
		level, ok := named(value)
		if !ok {
			return nil, false
		}
		levels = append(levels, level)
	}
	return levels, assigned
}

func assignedTo(body *ast.BlockStmt, variable string) ([]ast.Expr, bool) {
	var values []ast.Expr
	assigned := false
	ast.Inspect(body, func(node ast.Node) bool {
		switch statement := node.(type) {
		case *ast.AssignStmt:
			for index, target := range statement.Lhs {
				if named, ok := target.(*ast.Ident); ok && named.Name == variable && index < len(statement.Rhs) {
					values, assigned = append(values, statement.Rhs[index]), true
				}
			}
		case *ast.ValueSpec:
			for index, name := range statement.Names {
				if name.Name == variable && index < len(statement.Values) {
					values, assigned = append(values, statement.Values[index]), true
				}
			}
		}
		return true
	})
	return values, assigned
}

// A line's fields are read from what it is handed: an attribute made where it
// is written, a key written before its value, or a slice the function builds
// from those and from nothing else.
func (s *instrumentedSource) fieldsOf(arguments []ast.Expr, spread bool, path string, imports map[string]string, body *ast.BlockStmt) ([]string, string) {
	var fields []string
	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]
		if spread && index == len(arguments)-1 {
			built, refusal := s.builtSlice(argument, path, imports, body)
			if refusal != "" {
				return nil, refusal
			}
			fields = append(fields, built...)
			continue
		}
		key := argument
		if call, ok := argument.(*ast.CallExpr); ok {
			if !madeBySlog(call, imports) || len(call.Args) == 0 {
				return nil, "a field made by something other than slog"
			}
			key = call.Args[0]
		} else {
			index++
		}
		name, refusal := s.fieldName(key, path, imports)
		if refusal != "" {
			return nil, refusal
		}
		fields = append(fields, name)
	}
	return fields, ""
}

func madeBySlog(call *ast.CallExpr, imports map[string]string) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	owner, ok := selector.X.(*ast.Ident)
	return ok && imports[owner.Name] == slogPath
}

func (s *instrumentedSource) fieldName(key ast.Expr, path string, imports map[string]string) (string, string) {
	if name, constant := s.text(key, path, imports); constant {
		if !fieldName.MatchString(name) {
			return "", fmt.Sprintf("the field %q, which is not a snake_case name", name)
		}
		return name, ""
	}
	if joined, ok := key.(*ast.BinaryExpr); ok && joined.Op == token.ADD {
		if prefix, constant := s.text(joined.X, path, imports); constant && strings.HasSuffix(prefix, ".") {
			return prefix + "*", ""
		}
	}
	return "", "a field named by something other than a constant or a constant prefix ending in a dot"
}

func (s *instrumentedSource) builtSlice(argument ast.Expr, path string, imports map[string]string, body *ast.BlockStmt) ([]string, string) {
	variable, ok := argument.(*ast.Ident)
	if !ok {
		return nil, "a slice of fields made elsewhere"
	}
	values, assigned := assignedTo(body, variable.Name)
	if !assigned {
		return nil, "a slice of fields made elsewhere"
	}
	var elements []ast.Expr
	for _, value := range values {
		switch built := value.(type) {
		case *ast.CompositeLit:
			elements = append(elements, built.Elts...)
		case *ast.CallExpr:
			appending, isIdent := built.Fun.(*ast.Ident)
			if !isIdent || appending.Name != "append" || len(built.Args) == 0 || built.Ellipsis.IsValid() {
				return nil, "a slice of fields made by something other than a literal and append"
			}
			if first, isIdent := built.Args[0].(*ast.Ident); !isIdent || first.Name != variable.Name {
				return nil, "a slice of fields made by something other than a literal and append"
			}
			elements = append(elements, built.Args[1:]...)
		default:
			return nil, "a slice of fields made by something other than a literal and append"
		}
	}
	return s.fieldsOf(elements, false, path, imports, body)
}

func (s *instrumentedSource) everyLine() []loggedLine {
	var lines []loggedLine
	for _, entry := range s.functions {
		lines = append(lines, entry.logs...)
	}
	for _, entry := range s.methods {
		lines = append(lines, entry.logs...)
	}
	return lines
}

func (d signalDocument) logsFor(t *testing.T, executable string) ([]loggedEvent, bool) {
	t.Helper()
	if service, isService := d.services[executable]; isService {
		declared := slices.Clone(service.logs)
		for _, anchor := range service.carries {
			declared = append(declared, d.setLogs[anchor]...)
		}
		return declared, true
	}
	declared, isJob := d.jobLogs[executable]
	return declared, isJob || slices.Contains(d.jobs, executable)
}

func (d *signalDocument) readLogRow(t *testing.T, number int, section, heading, line string) {
	t.Helper()
	if line == "" || strings.HasPrefix(line, "| Event |") || strings.HasPrefix(line, "| --- |") {
		return
	}
	found := contractEvent.FindStringSubmatch(line)
	if found == nil {
		t.Errorf("docs/%s:%d follows Logs: and does not read as | `event` | levels | fields | meaning |", signalContract, number+1)
		return
	}
	event := loggedEvent{name: found[1]}
	for _, level := range strings.Split(found[2], ",") {
		level = strings.TrimSpace(level)
		if severity(level) < 0 {
			t.Errorf("docs/%s:%d logs %s at %q, which is no level", signalContract, number+1, event.name, level)
		}
		event.levels = append(event.levels, level)
	}
	for _, field := range backticked.FindAllStringSubmatch(found[3], -1) {
		event.fields = append(event.fields, placeholder.ReplaceAllString(field[1], "*"))
	}
	event = canonical(event)
	switch section {
	case "Shared signals":
		d.setLogs[heading] = append(d.setLogs[heading], event)
	case "Services":
		d.services[heading].logs = append(d.services[heading].logs, event)
	case "Jobs":
		d.jobLogs[heading] = append(d.jobLogs[heading], event)
	}
}

func TestEveryProcessLogsTheEventsItsContractDeclares(t *testing.T) {
	source := readInstrumentedSource(t)
	document := readSignalDocument(t)

	for executable, functions := range source.executables {
		logged := eventsOf(source.reachedLines(functions))
		declared, documented := document.logsFor(t, executable)
		if !documented {
			t.Errorf("cmd/%s logs %d events, and docs/%s has no section for it", executable, len(logged), signalContract)
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(logged)) {
			event := logged[name]
			at := slices.IndexFunc(declared, func(candidate loggedEvent) bool { return candidate.name == name })
			switch {
			case at < 0:
				t.Errorf("cmd/%s logs %s (%s), and docs/%s does not declare it for %s", executable, event, strings.Join(event.wheres, ", "), signalContract, executable)
			case !declared[at].same(event):
				t.Errorf("cmd/%s logs %s (%s), and docs/%s declares it as %s", executable, event, strings.Join(event.wheres, ", "), signalContract, declared[at])
			}
		}
		for index, event := range declared {
			if slices.ContainsFunc(declared[:index], func(earlier loggedEvent) bool { return earlier.name == event.name }) {
				t.Errorf("docs/%s declares %s twice for %s", signalContract, event.name, executable)
			}
			if _, written := logged[event.name]; !written {
				t.Errorf("docs/%s declares %s for %s, and cmd/%s logs no such event", signalContract, event, executable, executable)
			}
		}
	}
	for anchor, events := range document.setLogs {
		if len(events) > 0 && !slices.ContainsFunc(slices.Collect(maps.Values(document.services)), func(service *documentedService) bool { return slices.Contains(service.carries, anchor) }) {
			t.Errorf("docs/%s declares the log lines of #%s, and no service carries them", signalContract, anchor)
		}
	}
}

// A line no executable can be seen to reach would be missing from every
// section, so it is refused rather than left out of the contract.
func TestEveryLogLineIsWrittenWhereAProcessCanBeSeenToWriteIt(t *testing.T) {
	source := readInstrumentedSource(t)
	for _, refusal := range source.logRefusals {
		t.Error(refusal)
	}

	reached := map[string]bool{}
	for _, functions := range source.executables {
		for _, line := range source.reachedLines(functions) {
			reached[line.where] = true
		}
	}
	lines := source.everyLine()
	for _, line := range lines {
		if !reached[line.where] {
			t.Errorf("%s logs %s, and no executable can be seen to reach it", line.where, line.event)
		}
	}
	if len(lines) == 0 {
		t.Fatal("no log line was read, so nothing was checked")
	}
}

func TestEveryFieldALineCarriesBesideItsOwnIsDeclared(t *testing.T) {
	source := readInstrumentedSource(t)
	document := readSignalDocument(t)

	for _, field := range handlerFields {
		if document.fields[field] == "" {
			t.Errorf("the handler writes %s on every line, and docs/%s does not say so", field, signalContract)
		}
	}
	for _, field := range slices.Sorted(maps.Keys(source.carried)) {
		if document.fields[field] == "" {
			t.Errorf("%s gives a logger %s, and docs/%s does not say which lines carry it", strings.Join(source.carried[field], ", "), field, signalContract)
		}
	}
	carried := slices.Concat(handlerFields, slices.Collect(maps.Keys(source.carried)))
	for _, field := range slices.Sorted(maps.Keys(document.fields)) {
		if !slices.Contains(carried, field) {
			t.Errorf("docs/%s says which lines carry %s, and no logger is given it", signalContract, field)
		}
	}
}
