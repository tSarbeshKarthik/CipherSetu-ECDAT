"use client";

import { useEffect, useState } from "react";
import { getScanPolicy } from "../lib/api";
import type { CapabilityReport, PolicyResult } from "../lib/types";
import { EmptyState, ErrorBanner, Loading } from "./States";

export default function PolicyPanel({
  scanId,
  capabilitySnapshot,
}: {
  scanId: string;
  capabilitySnapshot: CapabilityReport | null;
}) {
  const [policy, setPolicy] = useState<PolicyResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    getScanPolicy(scanId)
      .then((p) => !cancelled && setPolicy(p))
      .catch((e) => !cancelled && setError(e instanceof Error ? e.message : "Failed to evaluate policy"))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [scanId]);

  if (loading) return <Loading label="Evaluating policy…" />;
  if (error) return <ErrorBanner message={error} />;
  if (!policy) return <EmptyState title="Policy unavailable" body="No policy result could be computed." />;

  return (
    <div>
      <div className={policy.status === "pass" ? "okBanner" : "errorBanner"} style={{ marginBottom: 18 }}>
        POLICY {policy.status.toUpperCase()} — {policy.violations.length} violation
        {policy.violations.length === 1 ? "" : "s"}, {policy.needs_investigation.length} needing investigation
      </div>

      <div className="metaRow" style={{ marginBottom: 16 }}>
        <span>Min confidence: {policy.policy.min_confidence}</span>
        <span>Fail on new quantum-vulnerable: {String(policy.policy.fail_on_new_quantum_vulnerable)}</span>
        <span>Fail on classically broken: {String(policy.policy.fail_on_classically_broken)}</span>
        <span>Fail on invalid CBOM: {String(policy.policy.fail_on_invalid_cbom)}</span>
        <span>Knowledge base {capabilitySnapshot?.knowledge_base_version ?? "unknown"}</span>
        <span>Risk policy {capabilitySnapshot?.risk_policy_version ?? "unknown"}</span>
      </div>

      {policy.violations.length > 0 && (
        <div className="diffList" style={{ marginBottom: 16 }}>
          <h4>Violations</h4>
          {policy.violations.map((v, i) => (
            <div key={i} className="diffRow added">
              [{v.category}] {v.path ?? "n/a"}
              {v.line ? `:${v.line}` : ""} {v.primitive ?? ""} — {v.reason}
            </div>
          ))}
        </div>
      )}

      {policy.needs_investigation.length > 0 && (
        <div className="diffList">
          <h4>Needs investigation</h4>
          {policy.needs_investigation.map((v, i) => (
            <div key={i} className="diffRow">
              {v.path}
              {v.line ? `:${v.line}` : ""} {v.primitive} — {v.reason}
            </div>
          ))}
        </div>
      )}

      <p className="loadingLine" style={{ marginTop: 12 }}>
        This mirrors the deterministic CI policy gate (app/cli.py) -- exit code 0 on pass, 1 on fail, usable
        directly in CI without this UI.
      </p>
    </div>
  );
}
