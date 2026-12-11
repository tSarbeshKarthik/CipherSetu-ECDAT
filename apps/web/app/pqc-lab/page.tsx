"use client";

import { useEffect, useState } from "react";
import { getPqcCapability } from "../../lib/api";
import type { PqcCapabilityReport } from "../../lib/types";
import { ErrorBanner, Loading, WarnBanner } from "../../components/States";

export default function PqcLabPage() {
  const [report, setReport] = useState<PqcCapabilityReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getPqcCapability()
      .then(setReport)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load PQC capability"));
  }, []);

  return (
    <main className="pageWrap">
      <div className="pageHeader">
        <div>
          <h1>PQC Migration Lab</h1>
          <p>Compare viable post-quantum candidates using measured local data where available.</p>
        </div>
      </div>

      {error && <ErrorBanner message={error} />}
      {!report && !error && <Loading label="Checking PQC benchmarking capability…" />}

      {report && (
        <>
          {!report.benchmarking_available ? (
            <WarnBanner
              message={`NOT BENCHMARKED IN THIS ENVIRONMENT — ${report.reason}`}
            />
          ) : (
            <div className="okBanner">Local PQC measurement is available in this environment.</div>
          )}

          <div className="card" style={{ marginTop: 18, marginBottom: 24 }}>
            <h3 style={{ marginTop: 0 }}>Checked libraries</h3>
            <p className="loadingLine">
              {report.checked_libraries.join(", ")} -- a real local implementation (e.g. liboqs-python) must
              be importable for this lab to run actual key-generation / encapsulation / signing measurements.
              No values are ever invented from published papers and presented as local measurements.
            </p>
          </div>

          <h3>Measured locally</h3>
          {report.measured.length === 0 ? (
            <div className="emptyState">
              <h3>No local measurements</h3>
              <p>
                {report.benchmarking_available
                  ? "A PQC library is importable but no measurement has been run yet."
                  : "Real local benchmarking requires a PQC implementation this environment does not have. See CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md for how to enable it on a network-connected machine."}
              </p>
            </div>
          ) : (
            <div className="tableWrap" style={{ marginBottom: 26 }}>
              <table className="pqcTable">
                <thead>
                  <tr>
                    <th>Operation</th>
                    <th>Iterations</th>
                    <th>Median (ms)</th>
                    <th>p95 (ms)</th>
                    <th>Library</th>
                    <th>Measured at</th>
                  </tr>
                </thead>
                <tbody>
                  {report.measured.map((m, i) => (
                    <tr key={i}>
                      <td>{m.operation}</td>
                      <td>{m.iterations}</td>
                      <td>{m.median_ms.toFixed(3)}</td>
                      <td>{m.p95_ms.toFixed(3)}</td>
                      <td>
                        {m.library} {m.library_version}
                      </td>
                      <td>{new Date(m.measured_at).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h3>Standard / specification object sizes</h3>
          <p className="loadingLine" style={{ marginBottom: 10 }}>
            STANDARD VALUE -- sourced from the NIST FIPS specification, not measured locally. Never mixed
            with the measured table above.
          </p>
          <div className="tableWrap">
            <table className="pqcTable">
              <thead>
                <tr>
                  <th>Algorithm</th>
                  <th>Parameter set</th>
                  <th>Security category</th>
                  <th>Public key</th>
                  <th>Private key</th>
                  <th>Ciphertext</th>
                  <th>Signature</th>
                  <th>Shared secret</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {report.standard_sizes.map((s, i) => (
                  <tr key={i}>
                    <td>{s.algorithm}</td>
                    <td>{s.parameter_set}</td>
                    <td>{s.security_category ?? "—"}</td>
                    <td>{s.public_key_bytes ? `${s.public_key_bytes} B` : "—"}</td>
                    <td>{s.private_key_bytes ? `${s.private_key_bytes} B` : "—"}</td>
                    <td>{s.ciphertext_bytes ? `${s.ciphertext_bytes} B` : "—"}</td>
                    <td>{s.signature_bytes ? `${s.signature_bytes} B` : "—"}</td>
                    <td>{s.shared_secret_bytes ? `${s.shared_secret_bytes} B` : "—"}</td>
                    <td>
                      <span className="sourceTag">{s.source}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </main>
  );
}
