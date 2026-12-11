// STATUS: WRITTEN BUT NOT EXECUTED IN THIS ENVIRONMENT -- see
// CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md.
import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import CbomPanel from "../components/CbomPanel";

const validCbom = {
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  components: [{ name: "openssl-rsa-signing", type: "cryptographic-asset", "bom-ref": "crypto/rsa-1" }],
};

describe("CbomPanel", () => {
  it("shows VALID only when cbomValid=true was passed from the real backend validation result", () => {
    render(<CbomPanel cbom={validCbom} cbomValid={true} cbomValidationErrors={[]} scanId="scan-1" />);
    expect(screen.getByText("VALID")).toBeInTheDocument();
  });

  it("shows INVALID and the concrete validation errors when the backend validator failed", () => {
    render(
      <CbomPanel
        cbom={validCbom}
        cbomValid={false}
        cbomValidationErrors={["$.components[0]: 'type' is a required property"]}
        scanId="scan-1"
      />,
    );
    expect(screen.getByText("INVALID")).toBeInTheDocument();
    expect(screen.getByText(/required property/)).toBeInTheDocument();
  });

  it("never renders VALID when cbomValid is false, regardless of document contents", () => {
    render(<CbomPanel cbom={validCbom} cbomValid={false} cbomValidationErrors={["schema error"]} scanId="scan-1" />);
    expect(screen.queryByText("VALID")).not.toBeInTheDocument();
  });

  it("renders an honest empty state when no CBOM was recorded", () => {
    render(<CbomPanel cbom={{}} cbomValid={false} cbomValidationErrors={[]} scanId="scan-1" />);
    expect(screen.getByText(/cbom unavailable/i)).toBeInTheDocument();
  });
});
