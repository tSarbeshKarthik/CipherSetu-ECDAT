// Types mirror services/api/app/models.py, persistence.py, capability.py, graph.py,
// change_control.py and the new pqc_lab.py contracts exactly. Do not invent fields
// here that the backend does not produce -- if a value isn't in the API response,
// the UI must render it as "unavailable", not synthesize it.

export type SourceType = "source" | "dependency" | "binary" | "container" | "certificate";

export type QuantumStatus =
  | "vulnerable"
  | "partially-affected"
  | "not-broken-by-known-quantum-attack"
  | "unknown";

export type Finding = {
  finding_id: string;
  source_type: SourceType;
  path: string;
  line?: number | null;
  language?: string | null;
  library?: string | null;
  primitive: string;
  function: string;
  algorithm_family?: string | null;
  mode?: string | null;
  key_size?: number | null;
  version?: string | null;
  confidence: number;
  evidence: string;
  provenance: string[];
  quantum_status: QuantumStatus;
  notes?: string[];
  metadata?: Record<string, unknown>;
};

export type Priority = "P0" | "P1" | "P2" | "P3";

export type MoscaScenario = {
  horizon_years: number;
  exposure_years: number;
  at_risk: boolean;
};

export type ClassicalSecurityStatus =
  | "classically-broken"
  | "deprecated"
  | "acceptable"
  | "quantum-safe-standard"
  | "unknown";

export type EvidenceActionability = "confirmed" | "verify-recommended" | "investigation-required";

export type HndlStatus = "applicable" | "not-applicable" | "unresolved";

export type Risk = {
  finding_id: string;
  /** Legacy mirrors of quantum_migration_score / quantum_priority. These represent
   *  POST-QUANTUM MIGRATION URGENCY only, never generic business importance. */
  score: number;
  priority: Priority;
  mosca_at_risk: boolean;
  harvest_now_decrypt_later: boolean;
  recommended_action: string;
  rationale?: string[];

  // Separated risk dimensions -- always prefer these over the legacy mirrors above.
  quantum_vulnerable?: boolean;
  quantum_migration_score?: number;
  quantum_priority?: Priority;
  business_impact_score?: number;
  business_impact_level?: "low" | "moderate" | "high" | "critical";
  classical_security_status?: ClassicalSecurityStatus;
  evidence_confidence?: number;
  evidence_actionability?: EvidenceActionability;
  mosca_scenarios?: MoscaScenario[];
  hndl_status?: HndlStatus;
  hndl_rationale?: string;
  policy_version?: string;
};

export type MigrationCandidate = {
  current_primitive: string;
  current_function: string;
  candidate: string;
  transition_mode: string;
  security_basis: string;
  compatibility_notes: string;
  overhead_profile: "low" | "moderate" | "high" | "context-dependent";
  implementation_effort: "low" | "moderate" | "high";
  fit_score: number;
  status: "resolved" | "abstain";
};

export type ScanSummary = {
  files_considered: number;
  files_scanned: number;
  findings: number;
  vulnerable_findings: number;
  ignored_files: number;
  source_findings: number;
  dependency_findings: number;
  binary_findings: number;
  container_findings: number;
  certificate_findings: number;
};

export type GraphNode = {
  id: string;
  label: string;
  type: string;
  [key: string]: unknown;
};

export type GraphEdge = {
  source: string;
  target: string;
  relationship: string;
  finding_id?: string;
  rule?: string;
  [key: string]: unknown;
};

export type CryptoGraph = {
  nodes: GraphNode[];
  edges: GraphEdge[];
};

/** Ephemeral, unpersisted scan result -- the shape returned by
 *  POST /api/v1/scans/archive. Kept for backward compatibility with the
 *  original synchronous quick-scan flow. */
export type ScanResponse = {
  scan_id: string;
  summary: ScanSummary;
  findings: Finding[];
  risk: Risk[];
  cbom: Record<string, unknown>;
  graph: CryptoGraph;
  recommendations: MigrationCandidate[];
};

export type CapabilityStatusValue = "AVAILABLE" | "DEGRADED" | "UNAVAILABLE";

export type CapabilityCheck = {
  name: string;
  status: CapabilityStatusValue;
  detail: string;
  fallback?: string | null;
  dependency?: string | null;
  version?: string | null;
};

export type CapabilityReport = {
  overall: CapabilityStatusValue;
  engine_version: string;
  knowledge_base_version: string;
  risk_policy_version: string;
  python_version: string;
  capabilities: CapabilityCheck[];
};

export type JobStatusValue = "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED" | "CANCELLED";

export type JobStatus = {
  scan_id: string;
  status: JobStatusValue;
  created_at?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  error?: string | null;
  warnings?: string[];
};

/** Full persisted scan, as returned by GET /api/v1/scans/{id}/result
 *  (services/api/app/persistence.py Scan.as_dict()). */
export type PersistedScan = {
  scan_id: string;
  project_id: string;
  created_at?: string | null;
  status: JobStatusValue;
  engine_version: string;
  knowledge_base_version: string;
  risk_policy_version: string;
  capability_snapshot: CapabilityReport | Record<string, never>;
  summary: ScanSummary | Record<string, never>;
  findings: Finding[];
  cbom: Record<string, unknown>;
  graph: CryptoGraph;
  risk: Risk[];
  recommendations: MigrationCandidate[];
  cbom_valid: boolean;
  cbom_validation_errors: string[];
};

export type Project = {
  project_id: string;
  name: string;
  created_at: string;
};

export type ScanHistoryEntry = {
  scan_id: string;
  status: JobStatusValue;
  created_at?: string | null;
};

export type ProjectDetail = Project & {
  scans: ScanHistoryEntry[];
};

export type BusinessContextInput = {
  data_sensitivity: "low" | "moderate" | "high" | "critical";
  data_lifetime_years: number;
  business_criticality: "low" | "moderate" | "high" | "critical";
  migration_time_years: number;
  internet_exposed: boolean;
  compliance_required: boolean;
};

export type PolicyViolation = {
  finding_id: string | null;
  path: string | null;
  line: number | null;
  primitive: string | null;
  function?: string;
  reason: string;
  category: string;
};

export type PolicyNeedsInvestigation = {
  finding_id: string;
  path: string;
  line: number | null;
  primitive: string;
  reason: string;
};

export type PolicyResult = {
  status: "pass" | "fail";
  violations: PolicyViolation[];
  needs_investigation: PolicyNeedsInvestigation[];
  policy: {
    fail_on_new_quantum_vulnerable: boolean;
    min_confidence: number;
    fail_on_classically_broken: boolean;
    fail_on_invalid_cbom: boolean;
  };
};

export type CbomDiff = {
  added: Array<Record<string, unknown>>;
  removed: Array<Record<string, unknown>>;
  unchanged_count: number;
  summary: { added: number; removed: number; unchanged: number };
};

export type PriorityChange = {
  finding_id: string;
  before_priority: Priority;
  after_priority: Priority;
  before_score: number;
  after_score: number;
};

export type ScanDiff = {
  before_scan_id: string;
  after_scan_id: string;
  findings_added: Finding[];
  findings_removed: Finding[];
  priority_changes: PriorityChange[];
  cbom_diff: CbomDiff;
  summary: {
    findings_added: number;
    findings_removed: number;
    priority_changes: number;
    cbom_components_added: number;
    cbom_components_removed: number;
  };
};

/** GET /api/v1/pqc/capability -- see app/pqc_lab.py. NO FAKE BENCHMARKS: `measured`
 *  is only ever populated from a real local run; otherwise it stays empty and the UI
 *  must render "NOT BENCHMARKED IN THIS ENVIRONMENT", never a placeholder number. */
export type PqcStandardSizes = {
  algorithm: string;
  parameter_set: string;
  security_category: number | null;
  public_key_bytes?: number;
  private_key_bytes?: number;
  ciphertext_bytes?: number;
  signature_bytes?: number;
  shared_secret_bytes?: number;
  source: string;
};

export type PqcMeasurement = {
  operation: string;
  iterations: number;
  median_ms: number;
  p95_ms: number;
  library: string;
  library_version: string;
  measured_at: string;
};

export type PqcCapabilityReport = {
  benchmarking_available: boolean;
  status: "AVAILABLE" | "UNAVAILABLE";
  reason: string;
  checked_libraries: string[];
  standard_sizes: PqcStandardSizes[];
  measured: PqcMeasurement[];
};

export type DemoSeedResult = {
  project_id: string;
  scan_id: string;
  label: string;
};
