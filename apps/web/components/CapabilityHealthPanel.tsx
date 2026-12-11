"use client";

import type { CapabilityReport, JobStatusValue } from "../lib/types";

export function JobStatusPill({ status }: { status: JobStatusValue }) {
  return (
    <span className={`jobStatus ${status}`}>
      {(status === "QUEUED" || status === "RUNNING") && <span className="spinDot" />}
      {status}
    </span>
  );
}

/** A judge must immediately understand whether a result came from full structured
 *  analysis or a degraded fallback -- this renders the REAL per-scan (or live
 *  system) capability_report(), never a static hand-written list. */
export default function CapabilityHealthPanel({ report }: { report: CapabilityReport | null }) {
  if (!report) {
    return (
      <div className="emptyState">
        <h3>Capability snapshot unavailable</h3>
        <p>This scan did not record a capability snapshot.</p>
      </div>
    );
  }
  return (
    <div>
      <div className="metaRow" style={{ marginBottom: 14 }}>
        <span>
          Overall: <span className={`capStatus ${report.overall}`}>{report.overall}</span>
        </span>
        <span>Engine {report.engine_version}</span>
        <span>Knowledge base {report.knowledge_base_version}</span>
        <span>Risk policy {report.risk_policy_version}</span>
        <span>Python {report.python_version}</span>
      </div>
      <div className="capList">
        {report.capabilities.map((c) => (
          <div className="capRow" key={c.name}>
            <div>
              <div className="capName">{c.name}</div>
              <div className="capDetail">{c.detail}</div>
              {c.fallback && (
                <div className="capDetail">
                  Fallback: {c.fallback}
                </div>
              )}
            </div>
            <span className={`capStatus ${c.status}`}>{c.status}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
