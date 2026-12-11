// STATUS: WRITTEN BUT NOT EXECUTED IN THIS ENVIRONMENT (no npm network access here --
// see CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md). Run with `npm test` on a
// network-enabled machine before trusting these results.
import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { HndlBadge, MoscaTimeline, RiskDimensionCards } from "../components/RiskDimensions";
import type { Risk } from "../lib/types";

const criticalAesLowPriority: Risk = {
  finding_id: "f-aes-1",
  score: 15,
  priority: "P3",
  mosca_at_risk: false,
  harvest_now_decrypt_later: false,
  recommended_action: "No PQC migration required; symmetric primitive.",
  quantum_priority: "P3",
  quantum_migration_score: 15,
  business_impact_level: "critical",
  business_impact_score: 95,
  classical_security_status: "acceptable",
  hndl_status: "not-applicable",
  evidence_actionability: "confirmed",
  evidence_confidence: 0.97,
};

const rsaSignature: Risk = {
  finding_id: "f-rsa-sign-1",
  score: 80,
  priority: "P1",
  mosca_at_risk: true,
  harvest_now_decrypt_later: false,
  recommended_action: "Plan ML-DSA migration.",
  quantum_priority: "P1",
  quantum_migration_score: 80,
  hndl_status: "not-applicable",
  hndl_rationale: "Signatures do not expose confidentiality to harvest-now-decrypt-later.",
  classical_security_status: "acceptable",
};

const rsaEncryption: Risk = {
  finding_id: "f-rsa-enc-1",
  score: 90,
  priority: "P0",
  mosca_at_risk: true,
  harvest_now_decrypt_later: true,
  recommended_action: "Plan ML-KEM + AEAD redesign.",
  quantum_priority: "P0",
  quantum_migration_score: 90,
  hndl_status: "applicable",
  hndl_rationale: "Confidentiality-lifetime exceeds the migration-time budget under the quantum horizon scenario.",
};

describe("RiskDimensionCards", () => {
  it("shows critical business impact alongside a LOW quantum priority for AES-GCM (important != urgent PQC migration)", () => {
    render(<RiskDimensionCards risk={criticalAesLowPriority} />);
    expect(screen.getByText("P3")).toBeInTheDocument();
    expect(screen.getByText(/critical/i)).toBeInTheDocument();
  });

  it("never collapses quantum priority and business impact into a single generic score", () => {
    render(<RiskDimensionCards risk={criticalAesLowPriority} />);
    expect(screen.getByText("Quantum migration priority")).toBeInTheDocument();
    expect(screen.getByText("Business impact")).toBeInTheDocument();
  });
});

describe("HndlBadge", () => {
  it("shows HNDL not-applicable for RSA signature findings", () => {
    render(<HndlBadge risk={rsaSignature} />);
    expect(screen.getByText(/not applicable/i)).toBeInTheDocument();
  });

  it("shows HNDL applicable for RSA encryption/key-establishment findings", () => {
    render(<HndlBadge risk={rsaEncryption} />);
    expect(screen.getByText(/^HNDL: Applicable$/)).toBeInTheDocument();
  });

  it("shows HNDL unresolved when the cryptographic role is unresolved", () => {
    const unresolved: Risk = { ...rsaSignature, hndl_status: "unresolved" };
    render(<HndlBadge risk={unresolved} />);
    expect(screen.getByText(/unresolved/i)).toBeInTheDocument();
  });
});

describe("MoscaTimeline", () => {
  it("renders each horizon as AT RISK or NOT YET, labelled as scenarios not predictions", () => {
    const risk: Risk = {
      ...rsaEncryption,
      mosca_scenarios: [
        { horizon_years: 5, exposure_years: 15, at_risk: true },
        { horizon_years: 10, exposure_years: 20, at_risk: true },
        { horizon_years: 15, exposure_years: 25, at_risk: false },
        { horizon_years: 20, exposure_years: 30, at_risk: false },
      ],
    };
    render(<MoscaTimeline risk={risk} />);
    expect(screen.getAllByText("AT RISK")).toHaveLength(2);
    expect(screen.getAllByText("NOT YET")).toHaveLength(2);
    expect(screen.getByText(/scenario analysis only/i)).toBeInTheDocument();
  });

  it("renders an honest empty state when no scenarios were recorded", () => {
    const risk: Risk = { ...rsaEncryption, mosca_scenarios: [] };
    render(<MoscaTimeline risk={risk} />);
    expect(screen.getByText(/no mosca scenario data/i)).toBeInTheDocument();
  });
});
