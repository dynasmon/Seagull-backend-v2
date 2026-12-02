package clickhouse

// A component reaches the store as itself: its user is its name, and what it may
// do there is its grant. A grant reads with SELECT and writes with INSERT. Only
// the audit writer removes anything, the entries and checkpoints of a chain a
// retention pruned, with ALTER DELETE: it already holds the key that seals the
// trail. No component alters, truncates, drops or optimizes, and none
// administers, because the schema, its rebuilds and the users are the
// migrator's.
type Component string

const (
	EventWriter          Component = "event-writer"
	DetectionWriter      Component = "detection-writer"
	InventoryProjector   Component = "inventory-projector"
	StatusProjector      Component = "status-projector"
	AssessmentProjector  Component = "assessment-projector"
	AgentFindingWriter   Component = "agent-finding-writer"
	AdvisoryWriter       Component = "advisory-writer"
	FindingWriter        Component = "finding-writer"
	VulnerabilityMatcher Component = "vulnerability-matcher"
	AuditWriter          Component = "audit-writer"
	QueryAPI             Component = "query-api"
	ControlAPI           Component = "control-api"
)

type Grant struct {
	Component Component
	Reads     []string
	Inserts   []string
	Deletes   []string
}

// What each component's adapters ask of the store, and only that. A component
// that verifies its schema before it serves reads the migrations ledger.
func Grants() []Grant {
	return []Grant{
		{Component: EventWriter, Reads: []string{ledger}, Inserts: []string{table}},
		{Component: DetectionWriter, Reads: []string{ledger}, Inserts: []string{detectionTable}},
		{Component: InventoryProjector, Reads: []string{ledger}, Inserts: []string{inventoryTable, holderTable, scanTable}},
		{Component: StatusProjector, Reads: []string{ledger}, Inserts: []string{statusTable}},
		{Component: AssessmentProjector, Reads: []string{ledger}, Inserts: []string{assessmentTable}},
		{Component: AgentFindingWriter, Reads: []string{ledger}, Inserts: []string{agentFindingsTable}},
		{Component: AdvisoryWriter, Reads: []string{ledger}, Inserts: []string{advisoryTable, affectedTable, feedSyncTable}},
		{Component: FindingWriter, Reads: []string{ledger}, Inserts: []string{findingTable, findingAssessmentTable}},
		{
			Component: VulnerabilityMatcher,
			Reads:     []string{ledger, inventoryTable, scanTable, holderTable, affectedTable, advisoryTable, feedSyncTable, findingTable},
		},
		{
			Component: AuditWriter,
			Reads:     []string{ledger, auditEntriesTable, auditCheckpointsTable},
			Inserts:   []string{auditEntriesTable, auditCheckpointsTable},
			Deletes:   []string{auditEntriesTable, auditCheckpointsTable},
		},
		{
			Component: QueryAPI,
			Reads: []string{ledger, table, detectionTable, inventoryTable, scanTable,
				findingTable, findingAssessmentTable, advisoryTable, affectedTable, auditEntriesTable, auditCheckpointsTable},
		},
		{Component: ControlAPI, Reads: []string{table, statusTable, assessmentTable, agentFindingsTable}},
	}
}
