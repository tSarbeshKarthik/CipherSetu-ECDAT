// STATUS: WRITTEN BUT NOT EXECUTED IN THIS ENVIRONMENT -- see
// CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md.
import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import type { ScanDiff } from "../lib/types";

vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams({ before: "scan-before", after: "scan-after" }),
}));

const fakeDiff: ScanDiff = {
  before_scan_id: "scan-before",
  after_scan_id: "scan-after",
  findings_removed: [
    {
      finding_id: "f-rsa",
      source_type: "source",
      path: "src/auth/signer.py",
      line: 42,
      primitive: "RSA-2048",
      function: "signature",
      confidence: 0.93,
      evidence: "call: rsa.sign(...)",
      provenance: ["python_ast"],
      quantum_status: "vulnerable",
    },
  ],
  findings_added: [
    {
      finding_id: "f-mldsa",
      source_type: "source",
      path: "src/auth/signer.py",
      line: 44,
      primitive: "ML-DSA-65",
      function: "signature",
      confidence: 0.9,
      evidence: "call: mldsa.sign(...)",
      provenance: ["python_ast"],
      quantum_status: "not-broken-by-known-quantum-attack",
    },
  ],
  priority_changes: [
    { finding_id: "f-rsa->f-mldsa", before_priority: "P1", after_priority: "P3", before_score: 80, after_score: 5 },
  ],
  cbom_diff: { added: [], removed: [], unchanged_count: 3, summary: { added: 1, removed: 1, unchanged: 3 } },
  summary: {
    findings_added: 1,
    findings_removed: 1,
    priority_changes: 1,
    cbom_components_added: 1,
    cbom_components_removed: 1,
  },
};

vi.mock("../lib/api", () => ({
  getScanDiff: vi.fn().mockResolvedValue(fakeDiff),
}));

describe("DiffPage", () => {
  it("renders the RSA-removed / ML-DSA-added remediation as a concrete added/removed pair, not a vague summary", async () => {
    const { default: DiffPage } = await import("../app/diff/page");
    render(<DiffPage />);

    expect(await screen.findByText(/REMOVED — RSA-2048/)).toBeInTheDocument();
    expect(await screen.findByText(/ADDED — ML-DSA-65/)).toBeInTheDocument();
  });

  it("never fabricates a risk-reduction percentage the backend didn't compute", async () => {
    const { default: DiffPage } = await import("../app/diff/page");
    render(<DiffPage />);
    expect(await screen.findByText(/does not define that metric yet/i)).toBeInTheDocument();
  });
});
