"use client";

import { useState } from "react";
import { quickScan, validateCbomDocument } from "../../lib/api";
import type { BusinessContextInput, ScanResponse } from "../../lib/types";
import NewScanForm from "../../components/NewScanForm";
import ScanWorkspace from "../../components/ScanWorkspace";

export default function QuickScanPage() {
  const [result, setResult] = useState<ScanResponse | null>(null);
  const [cbomValid, setCbomValid] = useState(false);
  const [cbomErrors, setCbomErrors] = useState<string[]>([]);

  async function handleSubmit(file: File, context: BusinessContextInput, horizon: number) {
    setResult(null);
    const r = await quickScan(file, context, horizon);
    setResult(r);
    try {
      const v = await validateCbomDocument(r.cbom);
      setCbomValid(v.valid);
      setCbomErrors(v.errors);
    } catch (e) {
      setCbomValid(false);
      setCbomErrors([e instanceof Error ? e.message : "CBOM validator unavailable"]);
    }
  }

  return (
    <main className="pageWrap">
      <div className="pageHeader">
        <div>
          <h1>Quick scan</h1>
          <p>
            One-off, unsaved scan -- results are not persisted to a project. For scan history, rescans and
            diffs, create a project instead.
          </p>
        </div>
      </div>

      <section className="workspace" style={{ padding: 0 }}>
        <NewScanForm onSubmit={handleSubmit} submitLabel="Run CipherSetu scan" />
        <aside className="explainPanel">
          <h3>What the scan produces</h3>
          <ol>
            <li>
              <b>Evidence inventory</b>
              <span>Exact path, line/symbol, library and confidence.</span>
            </li>
            <li>
              <b>CBOM + asset graph</b>
              <span>One correlated view of cryptographic dependencies.</span>
            </li>
            <li>
              <b>Quantum risk</b>
              <span>Mosca timing, HNDL exposure and priority queue.</span>
            </li>
            <li>
              <b>Migration intelligence</b>
              <span>Function-aware PQC / hybrid alternatives.</span>
            </li>
          </ol>
        </aside>
      </section>

      {result && (
        <section className="results" style={{ margin: "32px 0 0" }}>
          <div className="resultHeader">
            <div>
              <p className="eyebrow">SCAN COMPLETE (UNSAVED)</p>
              <h2>{result.scan_id}</h2>
            </div>
          </div>
          <ScanWorkspace
            scanId={result.scan_id}
            summary={result.summary}
            findings={result.findings}
            risk={result.risk}
            cbom={result.cbom}
            graph={result.graph}
            recommendations={result.recommendations}
            capabilitySnapshot={null}
            cbomValid={cbomValid}
            cbomValidationErrors={cbomErrors}
            persisted={false}
          />
        </section>
      )}
    </main>
  );
}
