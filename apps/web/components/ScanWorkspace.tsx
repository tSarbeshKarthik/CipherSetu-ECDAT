"use client";

import { useMemo, useState } from "react";
import type {
  CapabilityReport,
  CryptoGraph,
  Finding,
  MigrationCandidate,
  Priority,
  Risk,
  ScanSummary,
} from "../lib/types";
import CapabilityHealthPanel from "./CapabilityHealthPanel";
import CbomPanel from "./CbomPanel";
import ExportCenter from "./ExportCenter";
import FindingsExplorer from "./FindingsExplorer";
import GraphView from "./GraphView";
import PolicyPanel from "./PolicyPanel";
import RecommendationWorkspace from "./RecommendationWorkspace";
import { EmptyState } from "./States";

type Tab = "overview" | "findings" | "graph" | "recommendations" | "cbom" | "policy" | "export";

export default function ScanWorkspace({
  scanId,
  summary,
  findings,
  risk,
  cbom,
  graph,
  recommendations,
  capabilitySnapshot,
  cbomValid,
  cbomValidationErrors,
  persisted,
}: {
  scanId: string;
  summary: ScanSummary | Record<string, never>;
  findings: Finding[];
  risk: Risk[];
  cbom: Record<string, unknown>;
  graph: CryptoGraph;
  recommendations: MigrationCandidate[];
  capabilitySnapshot: CapabilityReport | null;
  cbomValid: boolean;
  cbomValidationErrors: string[];
  persisted: boolean;
}) {
  const [tab, setTab] = useState<Tab>("overview");

  const priorityCounts = useMemo(() => {
    const counts: Record<Priority, number> = { P0: 0, P1: 0, P2: 0, P3: 0 };
    risk.forEach((r) => {
      const p = r.quantum_priority ?? r.priority;
      counts[p] = (counts[p] ?? 0) + 1;
    });
    return counts;
  }, [risk]);

  const actionableRecs = recommendations.filter((r) => r.status === "resolved").length;
  const abstainRecs = recommendations.filter((r) => r.status === "abstain").length;

  const summaryFindings = "findings" in summary ? summary.findings : findings.length;
  const summaryVulnerable = "vulnerable_findings" in summary ? summary.vulnerable_findings : 0;

  return (
    <div>
      <div className="tabBar">
        {(
          [
            ["overview", "Overview"],
            ["findings", `Findings`],
            ["graph", "Asset graph"],
            ["recommendations", "Recommendations"],
            ["cbom", "CBOM"],
            ["policy", "Policy"],
            ["export", "Export"],
          ] as Array<[Tab, string]>
        ).map(([key, label]) => (
          <button key={key} className={`tabBtn ${tab === key ? "active" : ""}`} onClick={() => setTab(key)}>
            {label}
            {key === "findings" && <span className="tabCount">{findings.length}</span>}
          </button>
        ))}
      </div>

      {tab === "overview" && (
        <div>
          <div className="stats" style={{ marginBottom: 18 }}>
            <div>
              <span>{summaryFindings}</span>
              <small>Total findings</small>
            </div>
            <div>
              <span>{summaryVulnerable}</span>
              <small>Quantum-vulnerable</small>
            </div>
            <div>
              <span>{actionableRecs}</span>
              <small>Actionable migrations</small>
            </div>
            <div>
              <span>{abstainRecs}</span>
              <small>Needs correlation</small>
            </div>
          </div>
          <div className="priorityStrip" style={{ marginBottom: 24 }}>
            {(["P0", "P1", "P2", "P3"] as const).map((p) => (
              <div key={p}>
                <b>{p}</b>
                <span>{priorityCounts[p]}</span>
              </div>
            ))}
          </div>

          {"source_findings" in summary && (
            <div className="cardGrid" style={{ marginBottom: 24 }}>
              <div className="card">
                <div className="dimLabel">Source</div>
                <div className="dimValue">{summary.source_findings}</div>
              </div>
              <div className="card">
                <div className="dimLabel">Dependency</div>
                <div className="dimValue">{summary.dependency_findings}</div>
              </div>
              <div className="card">
                <div className="dimLabel">Binary</div>
                <div className="dimValue">{summary.binary_findings}</div>
              </div>
              <div className="card">
                <div className="dimLabel">Container</div>
                <div className="dimValue">{summary.container_findings}</div>
              </div>
              <div className="card">
                <div className="dimLabel">Certificate</div>
                <div className="dimValue">{summary.certificate_findings}</div>
              </div>
              <div className="card">
                <div className="dimLabel">Files scanned</div>
                <div className="dimValue">
                  {summary.files_scanned}/{summary.files_considered}
                </div>
              </div>
            </div>
          )}

          <h3>Capability health at scan time</h3>
          <CapabilityHealthPanel report={capabilitySnapshot} />
        </div>
      )}

      {tab === "findings" && (
        <FindingsExplorer
          findings={findings}
          risk={risk}
          recommendations={recommendations}
          capabilitySnapshot={capabilitySnapshot}
        />
      )}

      {tab === "graph" && <GraphView graph={graph} />}

      {tab === "recommendations" && <RecommendationWorkspace recommendations={recommendations} />}

      {tab === "cbom" && (
        <CbomPanel cbom={cbom} cbomValid={cbomValid} cbomValidationErrors={cbomValidationErrors} scanId={scanId} />
      )}

      {tab === "policy" &&
        (persisted ? (
          <PolicyPanel scanId={scanId} capabilitySnapshot={capabilitySnapshot} />
        ) : (
          <EmptyState
            title="Policy gate requires a saved project scan"
            body="This is an unsaved quick scan. Submit the scan under a project to get a persisted scan_id, which the CI policy gate and SARIF export are evaluated against."
          />
        ))}

      {tab === "export" && (
        <ExportCenter
          scanId={scanId}
          findings={findings}
          risk={risk}
          recommendations={recommendations}
          graph={graph}
          persisted={persisted}
        />
      )}
    </div>
  );
}
