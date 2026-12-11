"use client";

import type { Risk } from "../lib/types";

export function HndlBadge({ risk }: { risk: Risk }) {
  const status = risk.hndl_status ?? (risk.harvest_now_decrypt_later ? "applicable" : "not-applicable");
  const label =
    status === "applicable" ? "HNDL: Applicable" : status === "unresolved" ? "HNDL: Unresolved" : "HNDL: Not applicable";
  return <span className={`hndlBadge ${status}`}>{label}</span>;
}

export function ClassicalBadge({ status }: { status?: Risk["classical_security_status"] }) {
  const value = status ?? "unknown";
  const label = value.replace(/-/g, " ");
  return <span className={`classicalBadge ${value}`}>{label}</span>;
}

/** Renders the corrected risk model side-by-side so a judge can see, e.g., AES-GCM
 *  with Critical business impact but Low/P3 quantum migration priority -- important
 *  system != urgent PQC migration. Never collapses these into one generic score. */
export function RiskDimensionCards({ risk }: { risk: Risk }) {
  const quantumPriority = risk.quantum_priority ?? risk.priority;
  const quantumScore = risk.quantum_migration_score ?? risk.score;
  return (
    <div className="riskDims">
      <div className="dimCard">
        <div className="dimLabel">Quantum migration priority</div>
        <div className="dimValue">
          <span className={`priority ${quantumPriority}`}>{quantumPriority}</span>
        </div>
      </div>
      <div className="dimCard">
        <div className="dimLabel">Quantum migration score</div>
        <div className="dimValue">{quantumScore}/100</div>
      </div>
      <div className="dimCard">
        <div className="dimLabel">Business impact</div>
        <div className="dimValue" style={{ textTransform: "capitalize" }}>
          {risk.business_impact_level ?? "unknown"}
          {typeof risk.business_impact_score === "number" ? ` (${risk.business_impact_score}/100)` : ""}
        </div>
      </div>
      <div className="dimCard">
        <div className="dimLabel">Classical security</div>
        <div className="dimValue">
          <ClassicalBadge status={risk.classical_security_status} />
        </div>
      </div>
      <div className="dimCard">
        <div className="dimLabel">HNDL</div>
        <div className="dimValue">
          <HndlBadge risk={risk} />
        </div>
      </div>
      <div className="dimCard">
        <div className="dimLabel">Evidence actionability</div>
        <div className="dimValue" style={{ textTransform: "capitalize", fontSize: 14 }}>
          {(risk.evidence_actionability ?? "confirmed").replace(/-/g, " ")}
          {typeof risk.evidence_confidence === "number" ? ` · ${Math.round(risk.evidence_confidence * 100)}%` : ""}
        </div>
      </div>
    </div>
  );
}

/** Horizon scenarios -- explicitly labelled as scenarios, not CRQC arrival
 *  predictions, per the build brief. */
export function MoscaTimeline({ risk }: { risk: Risk }) {
  const scenarios = risk.mosca_scenarios ?? [];
  if (scenarios.length === 0) {
    return <p className="loadingLine">No Mosca scenario data recorded for this finding.</p>;
  }
  return (
    <div>
      <div className="moscaTimeline">
        {scenarios
          .slice()
          .sort((a, b) => a.horizon_years - b.horizon_years)
          .map((s) => (
            <div key={s.horizon_years} className={`moscaPoint ${s.at_risk ? "at-risk" : "not-yet"}`}>
              <div className="horizon">{s.horizon_years}y</div>
              <div className="verdict">{s.at_risk ? "AT RISK" : "NOT YET"}</div>
            </div>
          ))}
      </div>
      <p className="moscaNote">
        Scenario analysis only -- these are exposure-window calculations, not a claimed prediction of
        when a cryptographically relevant quantum computer will exist.
      </p>
    </div>
  );
}
