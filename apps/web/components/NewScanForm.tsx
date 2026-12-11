"use client";

import { FormEvent, useState } from "react";
import type { BusinessContextInput } from "../lib/types";
import { ErrorBanner } from "./States";

export default function NewScanForm({
  onSubmit,
  submitLabel,
  accept,
  helpText,
}: {
  onSubmit: (file: File, context: BusinessContextInput, quantumHorizonYears: number) => Promise<void>;
  submitLabel: string;
  accept?: string;
  helpText?: string;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [sensitivity, setSensitivity] = useState<BusinessContextInput["data_sensitivity"]>("high");
  const [criticality, setCriticality] = useState<BusinessContextInput["business_criticality"]>("high");
  const [lifetime, setLifetime] = useState(10);
  const [migration, setMigration] = useState(2);
  const [horizon, setHorizon] = useState(10);
  const [exposed, setExposed] = useState(true);
  const [compliance, setCompliance] = useState(true);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!file) return;
    setBusy(true);
    setError("");
    try {
      await onSubmit(
        file,
        {
          data_sensitivity: sensitivity,
          data_lifetime_years: lifetime,
          business_criticality: criticality,
          migration_time_years: migration,
          internet_exposed: exposed,
          compliance_required: compliance,
        },
        horizon,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan submission failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="scanPanel">
      <label className="dropzone">
        <input type="file" accept={accept ?? ".zip"} onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        <span className="dropTitle">{file ? file.name : "Choose a repository / archive ZIP"}</span>
        <span>{helpText ?? "No scanned application code is executed."}</span>
      </label>
      <p style={{ fontSize: 12, color: "#8894a0", margin: "4px 0 14px" }}>
        Business context below is operator/enterprise metadata you supply -- CipherSetu never infers it
        from source code.
      </p>
      <div className="grid2">
        <label>
          Data sensitivity
          <select value={sensitivity} onChange={(e) => setSensitivity(e.target.value as BusinessContextInput["data_sensitivity"])}>
            <option value="low">low</option>
            <option value="moderate">moderate</option>
            <option value="high">high</option>
            <option value="critical">critical</option>
          </select>
        </label>
        <label>
          Business criticality
          <select value={criticality} onChange={(e) => setCriticality(e.target.value as BusinessContextInput["business_criticality"])}>
            <option value="low">low</option>
            <option value="moderate">moderate</option>
            <option value="high">high</option>
            <option value="critical">critical</option>
          </select>
        </label>
        <label>
          Data confidentiality lifetime (years)
          <input type="number" value={lifetime} min={0} max={100} onChange={(e) => setLifetime(+e.target.value)} />
        </label>
        <label>
          Migration time (years)
          <input type="number" value={migration} min={0} max={30} onChange={(e) => setMigration(+e.target.value)} />
        </label>
        <label>
          Quantum horizon scenario (years)
          <input type="number" value={horizon} min={1} max={50} onChange={(e) => setHorizon(+e.target.value)} />
        </label>
        <label>
          Internet exposed
          <select value={exposed ? "yes" : "no"} onChange={(e) => setExposed(e.target.value === "yes")}>
            <option value="yes">yes</option>
            <option value="no">no</option>
          </select>
        </label>
        <label>
          Compliance required
          <select value={compliance ? "yes" : "no"} onChange={(e) => setCompliance(e.target.value === "yes")}>
            <option value="yes">yes</option>
            <option value="no">no</option>
          </select>
        </label>
      </div>
      <button className="btn" disabled={!file || busy}>
        {busy ? "Submitting…" : submitLabel}
      </button>
      {error && <ErrorBanner message={error} />}
    </form>
  );
}
