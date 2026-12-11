"use client";

import { useMemo, useState } from "react";
import type { CapabilityReport, Finding, MigrationCandidate, Risk } from "../lib/types";
import { HndlBadge, MoscaTimeline, RiskDimensionCards } from "./RiskDimensions";
import { EmptyState } from "./States";

function quantumStatusClass(status: string): string {
  if (status === "vulnerable") return "danger";
  if (status === "partially-affected") return "warning";
  if (status.includes("not-broken")) return "safe";
  return "neutral";
}

function findingRecommendation(
  finding: Finding,
  recommendations: MigrationCandidate[],
): MigrationCandidate | null {
  return (
    recommendations.find(
      (r) => r.current_primitive === finding.primitive && r.current_function === finding.function,
    ) ?? null
  );
}

export default function FindingsExplorer({
  findings,
  risk,
  recommendations,
  capabilitySnapshot,
}: {
  findings: Finding[];
  risk: Risk[];
  recommendations: MigrationCandidate[];
  capabilitySnapshot: CapabilityReport | null;
}) {
  const [sourceFilter, setSourceFilter] = useState("all");
  const [priorityFilter, setPriorityFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<Finding | null>(null);

  const riskById = useMemo(() => new Map(risk.map((r) => [r.finding_id, r])), [risk]);

  const filtered = useMemo(() => {
    return findings.filter((f) => {
      if (sourceFilter !== "all" && f.source_type !== sourceFilter) return false;
      const r = riskById.get(f.finding_id);
      const priority = r?.quantum_priority ?? r?.priority ?? "P3";
      if (priorityFilter !== "all" && priority !== priorityFilter) return false;
      if (search) {
        const haystack = `${f.path} ${f.primitive} ${f.function} ${f.library ?? ""}`.toLowerCase();
        if (!haystack.includes(search.toLowerCase())) return false;
      }
      return true;
    });
  }, [findings, riskById, sourceFilter, priorityFilter, search]);

  if (findings.length === 0) {
    return (
      <EmptyState
        title="No findings"
        body="This scan completed and reported zero cryptographic findings across source, dependency, binary, container and certificate evidence."
      />
    );
  }

  const selectedRisk = selected ? riskById.get(selected.finding_id) ?? null : null;
  const selectedRec = selected ? findingRecommendation(selected, recommendations) : null;
  const selectedCapability = selected
    ? capabilitySnapshot?.capabilities.find((c) => c.name.toLowerCase().includes(parserHint(selected)))
    : null;

  return (
    <div>
      <div className="findingsToolbar">
        <select value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)}>
          <option value="all">All sources</option>
          <option value="source">Source</option>
          <option value="dependency">Dependency</option>
          <option value="binary">Binary</option>
          <option value="container">Container</option>
          <option value="certificate">Certificate</option>
        </select>
        <select value={priorityFilter} onChange={(e) => setPriorityFilter(e.target.value)}>
          <option value="all">All priorities</option>
          <option value="P0">P0</option>
          <option value="P1">P1</option>
          <option value="P2">P2</option>
          <option value="P3">P3</option>
        </select>
        <input
          placeholder="Search path, primitive, library…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <span className="loadingLine">
          {filtered.length} of {findings.length} findings
        </span>
      </div>

      <div className="tableWrap">
        <table>
          <thead>
            <tr>
              <th>Priority</th>
              <th>Evidence</th>
              <th>Primitive</th>
              <th>Function</th>
              <th>Source</th>
              <th>Quantum status</th>
              <th>HNDL</th>
              <th>Confidence</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((f) => {
              const r = riskById.get(f.finding_id);
              return (
                <tr key={f.finding_id} className="clickableRow" onClick={() => setSelected(f)}>
                  <td>
                    <span className={`priority ${r?.quantum_priority ?? r?.priority ?? "P3"}`}>
                      {r?.quantum_priority ?? r?.priority ?? "P3"}
                    </span>
                  </td>
                  <td>
                    <b>
                      {f.path}
                      {f.line ? `:${f.line}` : ""}
                    </b>
                    <small>{f.evidence}</small>
                  </td>
                  <td>
                    {f.primitive}
                    {f.library ? <small>{f.library}</small> : null}
                  </td>
                  <td>{f.function}</td>
                  <td style={{ textTransform: "capitalize" }}>{f.source_type}</td>
                  <td>
                    <span className={`pill ${quantumStatusClass(f.quantum_status)}`}>{f.quantum_status}</span>
                  </td>
                  <td>{r ? <HndlBadge risk={r} /> : <span className="hndlBadge unresolved">Unknown</span>}</td>
                  <td>{Math.round(f.confidence * 100)}%</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {selected && (
        <div className="drawerOverlay" onClick={() => setSelected(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <button className="drawerClose" onClick={() => setSelected(null)} aria-label="Close">
              ×
            </button>
            <p className="eyebrow">FINDING {selected.finding_id}</p>
            <h2>
              {selected.primitive} — {selected.function}
            </h2>

            <div className="detailGrid">
              <div className="detailField">
                <div className="fLabel">Source</div>
                <div className="fValue" style={{ textTransform: "capitalize" }}>{selected.source_type}</div>
              </div>
              <div className="detailField">
                <div className="fLabel">Where</div>
                <div className="fValue">
                  {selected.path}
                  {selected.line ? `:${selected.line}` : ""}
                </div>
              </div>
              <div className="detailField">
                <div className="fLabel">Library / provider</div>
                <div className="fValue">{selected.library ?? "unattributed"}{selected.version ? ` (${selected.version})` : ""}</div>
              </div>
              <div className="detailField">
                <div className="fLabel">Confidence</div>
                <div className="fValue">{Math.round(selected.confidence * 100)}%</div>
              </div>
              <div className="detailField">
                <div className="fLabel">Quantum status</div>
                <div className="fValue">
                  <span className={`pill ${quantumStatusClass(selected.quantum_status)}`}>{selected.quantum_status}</span>
                </div>
              </div>
              <div className="detailField">
                <div className="fLabel">Parser / provenance</div>
                <div className="fValue">{selected.provenance.join(", ") || "unknown"}</div>
              </div>
              {selectedCapability && (
                <div className="detailField">
                  <div className="fLabel">Analyzer capability at scan time</div>
                  <div className="fValue">
                    <span className={`capStatus ${selectedCapability.status}`}>{selectedCapability.status}</span>{" "}
                    {selectedCapability.detail}
                  </div>
                </div>
              )}
              {selected.key_size && (
                <div className="detailField">
                  <div className="fLabel">Key size</div>
                  <div className="fValue">{selected.key_size} bits</div>
                </div>
              )}
              {selected.mode && (
                <div className="detailField">
                  <div className="fLabel">Mode</div>
                  <div className="fValue">{selected.mode}</div>
                </div>
              )}
            </div>

            <div className="detailField" style={{ marginBottom: 18 }}>
              <div className="fLabel">Evidence</div>
              <div className="evidenceBlock">{selected.evidence}</div>
            </div>

            {selected.notes && selected.notes.length > 0 && (
              <div className="detailField" style={{ marginBottom: 18 }}>
                <div className="fLabel">Notes</div>
                <ul>
                  {selected.notes.map((n, i) => (
                    <li key={i} style={{ fontSize: 13, color: "#454f57" }}>
                      {n}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {selectedRisk ? (
              <>
                <h3>Risk dimensions</h3>
                <RiskDimensionCards risk={selectedRisk} />
                <h3 style={{ marginTop: 20 }}>Mosca scenario analysis</h3>
                <MoscaTimeline risk={selectedRisk} />
                {selectedRisk.rationale && selectedRisk.rationale.length > 0 && (
                  <div className="detailField" style={{ marginTop: 18 }}>
                    <div className="fLabel">Why</div>
                    <ul>
                      {selectedRisk.rationale.map((r, i) => (
                        <li key={i} style={{ fontSize: 13, color: "#454f57" }}>
                          {r}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {selectedRisk.hndl_rationale && (
                  <div className="detailField" style={{ marginTop: 10 }}>
                    <div className="fLabel">HNDL rationale</div>
                    <div className="fValue">{selectedRisk.hndl_rationale}</div>
                  </div>
                )}
                <div className="detailField" style={{ marginTop: 10 }}>
                  <div className="fLabel">Policy / knowledge versions</div>
                  <div className="fValue">risk policy {selectedRisk.policy_version ?? "unknown"}</div>
                </div>
              </>
            ) : (
              <EmptyState title="No risk record" body="This finding has no associated risk scoring result." />
            )}

            {selectedRec ? (
              <>
                <h3 style={{ marginTop: 20 }}>Migration recommendation</h3>
                <div className={`recCard ${selectedRec.status === "abstain" ? "abstain" : ""}`}>
                  <span className={`recStatusPill ${selectedRec.status}`}>
                    {selectedRec.status === "abstain" ? "ABSTAIN / NEEDS CORRELATION" : "ACTIONABLE"}
                  </span>
                  <h4>{selectedRec.candidate}</h4>
                  <p>{selectedRec.security_basis}</p>
                  <p><b>Compatibility:</b> {selectedRec.compatibility_notes}</p>
                  <div className="recMeta">
                    <span>Transition: {selectedRec.transition_mode}</span>
                    <span>Overhead: {selectedRec.overhead_profile}</span>
                    <span>Effort: {selectedRec.implementation_effort}</span>
                    <span>Fit score: {selectedRec.fit_score}/100</span>
                  </div>
                </div>
              </>
            ) : (
              selected.quantum_status === "vulnerable" && (
                <EmptyState
                  title="No migration recommendation produced"
                  body="This finding is quantum-vulnerable but did not match a recommendation rule (e.g. a primitive outside the current function-aware ruleset)."
                />
              )
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function parserHint(finding: Finding): string {
  if (finding.source_type === "binary") return "lief";
  if (finding.source_type === "certificate") return "cryptography";
  if (finding.language?.toLowerCase() === "java" || finding.language?.toLowerCase() === "c" || finding.language?.toLowerCase() === "cpp") {
    return "tree_sitter";
  }
  if (finding.language?.toLowerCase() === "python") return "python_ast";
  return "";
}
