"use client";

import { downloadJson } from "../lib/api";
import { EmptyState } from "./States";

type CbomLike = {
  bomFormat?: string;
  specVersion?: string;
  components?: Array<Record<string, unknown>>;
};

export default function CbomPanel({
  cbom,
  cbomValid,
  cbomValidationErrors,
  scanId,
}: {
  cbom: Record<string, unknown>;
  cbomValid: boolean;
  cbomValidationErrors: string[];
  scanId: string;
}) {
  const doc = cbom as CbomLike;
  const components = doc.components ?? [];

  if (!doc.bomFormat && components.length === 0) {
    return <EmptyState title="CBOM unavailable" body="No CBOM document was recorded for this scan." />;
  }

  return (
    <div>
      <div className="metaRow" style={{ marginBottom: 16 }}>
        <span>
          {doc.bomFormat ?? "CycloneDX"} {doc.specVersion ?? ""}
        </span>
        <span>{components.length} crypto assets</span>
        <span className={`capStatus ${cbomValid ? "AVAILABLE" : "UNAVAILABLE"}`}>
          {cbomValid ? "VALID" : "INVALID"}
        </span>
      </div>

      {!cbomValid && cbomValidationErrors.length > 0 && (
        <div className="errorBanner" style={{ marginBottom: 16 }}>
          CycloneDX 1.6 schema validation failed ({cbomValidationErrors.length} error
          {cbomValidationErrors.length === 1 ? "" : "s"}):
          <ul>
            {cbomValidationErrors.slice(0, 8).map((err, i) => (
              <li key={i}>{err}</li>
            ))}
          </ul>
        </div>
      )}

      <button className="btn btnSecondary" onClick={() => downloadJson(`${scanId}-cbom.json`, cbom)}>
        Download CBOM JSON
      </button>

      {components.length > 0 && (
        <div className="tableWrap" style={{ marginTop: 18 }}>
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>bom-ref</th>
              </tr>
            </thead>
            <tbody>
              {components.slice(0, 200).map((c, i) => (
                <tr key={i}>
                  <td>{String(c.name ?? "unnamed")}</td>
                  <td>{String(c.type ?? "unknown")}</td>
                  <td style={{ fontFamily: "ui-monospace,monospace", fontSize: 11 }}>
                    {String(c["bom-ref"] ?? "")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {components.length > 200 && (
            <p className="loadingLine" style={{ padding: 10 }}>
              Showing first 200 of {components.length} components -- download the full CBOM for the rest.
            </p>
          )}
        </div>
      )}
    </div>
  );
}
