// STATUS: WRITTEN BUT NOT EXECUTED IN THIS ENVIRONMENT -- see
// CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md.
import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import CapabilityHealthPanel, { JobStatusPill } from "../components/CapabilityHealthPanel";
import type { CapabilityReport } from "../lib/types";

const degradedReport: CapabilityReport = {
  overall: "DEGRADED",
  engine_version: "2026.9.0",
  knowledge_base_version: "2026.9.0",
  risk_policy_version: "1.3.0",
  python_version: "3.12.3",
  capabilities: [
    { name: "Python AST", status: "AVAILABLE", detail: "ast module loaded" },
    { name: "Tree-sitter Java", status: "AVAILABLE", detail: "tree-sitter-language-pack loaded" },
    {
      name: "LIEF",
      status: "DEGRADED",
      detail: "lief import failed",
      fallback: "raw byte heuristic",
      dependency: "lief",
    },
  ],
};

describe("CapabilityHealthPanel", () => {
  it("renders a DEGRADED analyzer with its fallback strategy visible, not hidden", () => {
    render(<CapabilityHealthPanel report={degradedReport} />);
    expect(screen.getByText("LIEF")).toBeInTheDocument();
    expect(screen.getAllByText("DEGRADED").length).toBeGreaterThan(0);
    expect(screen.getByText(/raw byte heuristic/)).toBeInTheDocument();
  });

  it("renders each fully-available analyzer distinctly from the degraded one", () => {
    render(<CapabilityHealthPanel report={degradedReport} />);
    expect(screen.getAllByText("AVAILABLE").length).toBe(2);
  });

  it("renders an honest empty state when no capability snapshot was recorded", () => {
    render(<CapabilityHealthPanel report={null} />);
    expect(screen.getByText(/capability snapshot unavailable/i)).toBeInTheDocument();
  });
});

describe("JobStatusPill", () => {
  it("renders every backend job status value distinctly", () => {
    const { rerender } = render(<JobStatusPill status="QUEUED" />);
    expect(screen.getByText("QUEUED")).toBeInTheDocument();
    rerender(<JobStatusPill status="FAILED" />);
    expect(screen.getByText("FAILED")).toBeInTheDocument();
  });
});
