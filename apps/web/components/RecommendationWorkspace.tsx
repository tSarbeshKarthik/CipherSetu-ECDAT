"use client";

import type { MigrationCandidate } from "../lib/types";
import { EmptyState } from "./States";

export default function RecommendationWorkspace({
  recommendations,
}: {
  recommendations: MigrationCandidate[];
}) {
  if (recommendations.length === 0) {
    return (
      <EmptyState
        title="No migration recommendations"
        body="No quantum-vulnerable finding in this scan matched a function-aware recommendation rule -- either no quantum-vulnerable findings exist, or their cryptographic role wasn't confirmed. Unresolved RSA usage is reported here as ABSTAIN, not silently dropped, so check Findings for anything marked NEEDS CORRELATION."
      />
    );
  }

  const actionable = recommendations.filter((r) => r.status === "resolved");
  const abstained = recommendations.filter((r) => r.status === "abstain");

  return (
    <div>
      <div className="metaRow" style={{ marginBottom: 16 }}>
        <span>{actionable.length} actionable</span>
        <span>{abstained.length} abstain / needs correlation</span>
      </div>

      {recommendations.map((rec, i) => (
        <div key={i} className={`recCard ${rec.status === "abstain" ? "abstain" : ""}`}>
          <span className={`recStatusPill ${rec.status}`}>
            {rec.status === "abstain" ? "ABSTAIN / NEEDS CORRELATION" : "ACTIONABLE"}
          </span>
          <h4>
            {rec.current_primitive} ({rec.current_function}) → {rec.candidate}
          </h4>
          <p>{rec.security_basis}</p>
          <p>
            <b>Compatibility:</b> {rec.compatibility_notes}
          </p>
          <div className="recMeta">
            <span>Transition: {rec.transition_mode}</span>
            <span>Overhead: {rec.overhead_profile}</span>
            <span>Implementation effort: {rec.implementation_effort}</span>
            <span>Fit score: {rec.fit_score}/100</span>
          </div>
        </div>
      ))}
    </div>
  );
}
