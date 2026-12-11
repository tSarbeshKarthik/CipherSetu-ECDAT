"use client";

import { useState } from "react";
import { downloadJson, fetchExport } from "../lib/api";
import type { CryptoGraph, Finding, MigrationCandidate, Risk } from "../lib/types";
import { ErrorBanner } from "./States";

export default function ExportCenter({
  scanId,
  findings,
  risk,
  recommendations,
  graph,
  persisted,
}: {
  scanId: string;
  findings: Finding[];
  risk: Risk[];
  recommendations: MigrationCandidate[];
  graph: CryptoGraph;
  persisted: boolean;
}) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  async function exportRemote(kind: "cbom" | "sarif" | "report") {
    setBusy(kind);
    setError(null);
    try {
      const data = await fetchExport(scanId, kind);
      downloadJson(`${scanId}-${kind}.json`, data);
    } catch (e) {
      setError(e instanceof Error ? e.message : `Failed to export ${kind}`);
    } finally {
      setBusy(null);
    }
  }

  return (
    <div>
      <p style={{ color: "#5f6d78", fontSize: 13, marginBottom: 18 }}>
        No private-key contents or secrets are included in any export -- metadata only, per the security
        audit requirements. Exports come directly from the backend, never re-derived in this UI.
      </p>
      {error && <ErrorBanner message={error} />}
      {!persisted && (
        <p className="loadingLine" style={{ marginBottom: 12 }}>
          Backend-generated CBOM/SARIF/report exports require a persisted project scan; raw JSON downloads
          below work for any scan.
        </p>
      )}
      <div className="btnRow" style={{ marginTop: 12 }}>
        <button className="btn" disabled={busy === "cbom" || !persisted} onClick={() => exportRemote("cbom")}>
          {busy === "cbom" ? "Exporting…" : "Export CycloneDX CBOM"}
        </button>
        <button className="btn" disabled={busy === "sarif" || !persisted} onClick={() => exportRemote("sarif")}>
          {busy === "sarif" ? "Exporting…" : "Export SARIF 2.1.0"}
        </button>
        <button className="btn" disabled={busy === "report" || !persisted} onClick={() => exportRemote("report")}>
          {busy === "report" ? "Exporting…" : "Export full scan report JSON"}
        </button>
        <button className="btn btnSecondary" onClick={() => downloadJson(`${scanId}-findings.json`, findings)}>
          Findings JSON
        </button>
        <button className="btn btnSecondary" onClick={() => downloadJson(`${scanId}-risk.json`, risk)}>
          Risk JSON
        </button>
        <button
          className="btn btnSecondary"
          onClick={() => downloadJson(`${scanId}-recommendations.json`, recommendations)}
        >
          Recommendations JSON
        </button>
        <button className="btn btnSecondary" onClick={() => downloadJson(`${scanId}-graph.json`, graph)}>
          Graph JSON
        </button>
      </div>
    </div>
  );
}
