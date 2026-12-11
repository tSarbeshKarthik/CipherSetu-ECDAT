// STATUS: WRITTEN BUT NOT EXECUTED IN THIS ENVIRONMENT -- see
// CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md.
import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import FindingsExplorer from "../components/FindingsExplorer";
import type { Finding, Risk } from "../lib/types";

const rsaFinding: Finding = {
  finding_id: "f-1",
  source_type: "source",
  path: "src/auth/signer.py",
  line: 42,
  language: "python",
  library: "cryptography",
  primitive: "RSA-2048",
  function: "signature",
  confidence: 0.93,
  evidence: "call: rsa.sign(private_key, message, padding.PKCS1v15(), hashes.SHA256())",
  provenance: ["python_ast", "constant-resolution"],
  quantum_status: "vulnerable",
};

const rsaRisk: Risk = {
  finding_id: "f-1",
  score: 80,
  priority: "P1",
  mosca_at_risk: true,
  harvest_now_decrypt_later: false,
  recommended_action: "Plan ML-DSA migration.",
  quantum_priority: "P1",
  hndl_status: "not-applicable",
  mosca_scenarios: [{ horizon_years: 10, exposure_years: 10, at_risk: true }],
};

describe("FindingsExplorer", () => {
  it("opens a detail drawer showing the raw evidence string and parser provenance on row click", async () => {
    render(
      <FindingsExplorer
        findings={[rsaFinding]}
        risk={[rsaRisk]}
        recommendations={[]}
        capabilitySnapshot={null}
      />,
    );
    await userEvent.click(screen.getByText("src/auth/signer.py:42"));
    expect(screen.getByText(/rsa\.sign\(private_key/)).toBeInTheDocument();
    expect(screen.getByText(/python_ast, constant-resolution/)).toBeInTheDocument();
  });

  it("shows HNDL not-applicable in the drawer for an RSA signature finding", async () => {
    render(
      <FindingsExplorer
        findings={[rsaFinding]}
        risk={[rsaRisk]}
        recommendations={[]}
        capabilitySnapshot={null}
      />,
    );
    await userEvent.click(screen.getByText("src/auth/signer.py:42"));
    expect(screen.getByText(/HNDL: Not applicable/)).toBeInTheDocument();
  });

  it("renders an honest empty state when the scan produced zero findings", () => {
    render(<FindingsExplorer findings={[]} risk={[]} recommendations={[]} capabilitySnapshot={null} />);
    expect(screen.getByText(/no findings/i)).toBeInTheDocument();
  });
});
