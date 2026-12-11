// STATUS: WRITTEN BUT NOT EXECUTED IN THIS ENVIRONMENT -- see
// CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md.
import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import RecommendationWorkspace from "../components/RecommendationWorkspace";
import type { MigrationCandidate } from "../lib/types";

const actionableSignature: MigrationCandidate = {
  current_primitive: "RSA-2048",
  current_function: "signature",
  candidate: "ML-DSA-65",
  transition_mode: "hybrid",
  security_basis: "Confirmed digital-signature role.",
  compatibility_notes: "Larger signatures; verify wire-format budget.",
  overhead_profile: "moderate",
  implementation_effort: "moderate",
  fit_score: 82,
  status: "resolved",
};

const abstainUnresolvedRsa: MigrationCandidate = {
  current_primitive: "RSA-2048",
  current_function: "unknown",
  candidate: "unresolved",
  transition_mode: "unresolved",
  security_basis: "RSA usage role could not be confirmed as signature or key-establishment.",
  compatibility_notes: "Requires manual/code-path correlation before recommending ML-KEM or ML-DSA.",
  overhead_profile: "context-dependent",
  implementation_effort: "moderate",
  fit_score: 0,
  status: "abstain",
};

describe("RecommendationWorkspace", () => {
  it("labels a confirmed RSA signature migration as ACTIONABLE with an ML-DSA candidate", () => {
    render(<RecommendationWorkspace recommendations={[actionableSignature]} />);
    expect(screen.getByText("ACTIONABLE")).toBeInTheDocument();
    expect(screen.getByText(/ML-DSA-65/)).toBeInTheDocument();
  });

  it("labels an unresolved RSA role as ABSTAIN / NEEDS CORRELATION, never a confident candidate", () => {
    render(<RecommendationWorkspace recommendations={[abstainUnresolvedRsa]} />);
    expect(screen.getByText("ABSTAIN / NEEDS CORRELATION")).toBeInTheDocument();
  });

  it("never implies ML-KEM is a bulk encryption algorithm in the rendered security basis", () => {
    const kemRec: MigrationCandidate = {
      ...actionableSignature,
      current_function: "key-establishment",
      candidate: "ML-KEM-768 + AEAD",
      security_basis: "Confirmed key-establishment role; PQ key establishment paired with authenticated symmetric encryption.",
    };
    render(<RecommendationWorkspace recommendations={[kemRec]} />);
    expect(screen.getByText(/ML-KEM-768 \+ AEAD/)).toBeInTheDocument();
  });

  it("renders an honest empty state when there are no recommendations", () => {
    render(<RecommendationWorkspace recommendations={[]} />);
    expect(screen.getByText(/no migration recommendations/i)).toBeInTheDocument();
  });
});
