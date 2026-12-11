"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { getScanResult, getScanStatus } from "../../../lib/api";
import type { CapabilityReport, JobStatus, PersistedScan } from "../../../lib/types";
import { JobStatusPill } from "../../../components/CapabilityHealthPanel";
import ScanWorkspace from "../../../components/ScanWorkspace";
import { ErrorBanner, Loading, WarnBanner } from "../../../components/States";

const POLL_INTERVAL_MS = 1500;

function capabilitySnapshotOf(scan: PersistedScan): CapabilityReport | null {
  const snap = scan.capability_snapshot;
  return "capabilities" in snap ? (snap as CapabilityReport) : null;
}

export default function ScanDetailPage() {
  const params = useParams<{ id: string }>();
  const scanId = params.id;
  const [status, setStatus] = useState<JobStatus | null>(null);
  const [result, setResult] = useState<PersistedScan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    let cancelled = false;

    async function tick() {
      try {
        const s = await getScanStatus(scanId);
        if (cancelled) return;
        setStatus(s);
        if (s.status === "COMPLETED") {
          const r = await getScanResult(scanId);
          if (!cancelled) setResult(r);
          return;
        }
        if (s.status === "FAILED" || s.status === "CANCELLED") {
          return;
        }
        timerRef.current = setTimeout(tick, POLL_INTERVAL_MS);
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Failed to load scan status");
      }
    }

    tick();
    return () => {
      cancelled = true;
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, [scanId]);

  if (error) {
    return (
      <main className="pageWrap">
        <ErrorBanner message={error} />
      </main>
    );
  }

  if (!status) {
    return (
      <main className="pageWrap">
        <Loading label="Loading scan…" />
      </main>
    );
  }

  return (
    <main className="pageWrap">
      <div className="breadcrumb">
        <Link href="/">Projects</Link> / Scan {scanId}
      </div>
      <div className="pageHeader">
        <div>
          <h1>Scan {scanId}</h1>
          <p>
            <JobStatusPill status={status.status} />
          </p>
        </div>
      </div>

      {status.status === "QUEUED" && (
        <div className="card">
          <p>Job is queued and will start shortly. This page updates automatically.</p>
        </div>
      )}
      {status.status === "RUNNING" && (
        <div className="card">
          <p>Scan is running. CipherSetu does not fabricate a percentage-complete figure it cannot compute honestly -- this reflects live status only.</p>
        </div>
      )}
      {status.status === "FAILED" && (
        <ErrorBanner
          message={`Scan failed: ${status.error ? status.error.split("\n").slice(-1)[0] : "unknown error"}`}
        />
      )}
      {status.status === "CANCELLED" && <WarnBanner message="This scan was cancelled before it ran." />}
      {status.warnings && status.warnings.length > 0 && (
        <WarnBanner message={`${status.warnings.length} warning(s) during this scan: ${status.warnings.join("; ")}`} />
      )}

      {status.status === "COMPLETED" && result && (
        <div style={{ marginTop: 20 }}>
          <ScanWorkspace
            scanId={result.scan_id}
            summary={result.summary}
            findings={result.findings}
            risk={result.risk}
            cbom={result.cbom}
            graph={result.graph}
            recommendations={result.recommendations}
            capabilitySnapshot={capabilitySnapshotOf(result)}
            cbomValid={result.cbom_valid}
            cbomValidationErrors={result.cbom_validation_errors}
            persisted
          />
        </div>
      )}
    </main>
  );
}
