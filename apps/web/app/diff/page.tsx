"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { getScanDiff } from "../../lib/api";
import type { ScanDiff } from "../../lib/types";
import { EmptyState, ErrorBanner, Loading } from "../../components/States";

function DiffContent() {
  const params = useSearchParams();
  const before = params.get("before");
  const after = params.get("after");
  const [diff, setDiff] = useState<ScanDiff | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!before || !after) return;
    setDiff(null);
    setError(null);
    getScanDiff(before, after)
      .then(setDiff)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to compute diff"));
  }, [before, after]);

  if (!before || !after) {
    return (
      <main className="pageWrap">
        <EmptyState
          title="Choose two scans to compare"
          body="Open a project, select two scans in its history, then use Compare selected scans."
        />
      </main>
    );
  }

  return (
    <main className="pageWrap">
      <div className="pageHeader">
        <div>
          <h1>Remediation comparison</h1>
          <p>
            Before <Link href={`/scans/${before}`}>{before}</Link> → After{" "}
            <Link href={`/scans/${after}`}>{after}</Link>
          </p>
        </div>
      </div>

      {error && <ErrorBanner message={error} />}
      {!diff && !error && <Loading label="Computing diff…" />}

      {diff && (
        <>
          <div className="diffSummary">
            <div className="diffStat added">
              <span>{diff.summary.findings_added}</span>
              Findings added
            </div>
            <div className="diffStat removed">
              <span>{diff.summary.findings_removed}</span>
              Findings removed
            </div>
            <div className="diffStat changed">
              <span>{diff.summary.priority_changes}</span>
              Priority changes
            </div>
            <div className="diffStat removed">
              <span>{diff.summary.cbom_components_added}</span>
              CBOM components added
            </div>
            <div className="diffStat added">
              <span>{diff.summary.cbom_components_removed}</span>
              CBOM components removed
            </div>
          </div>
          <p className="loadingLine" style={{ marginBottom: 22 }}>
            No overall &ldquo;risk reduction %&rdquo; is shown here because the backend does not define that
            metric yet -- these are the exact before/after counts it does compute.
          </p>

          <div className="diffList">
            <h4>Findings removed (candidate remediation evidence)</h4>
            {diff.findings_removed.length === 0 ? (
              <div className="diffRow">None</div>
            ) : (
              diff.findings_removed.map((f) => (
                <div key={f.finding_id} className="diffRow removed">
                  REMOVED — {f.primitive} ({f.function}) at {f.path}
                  {f.line ? `:${f.line}` : ""}
                </div>
              ))
            )}
          </div>

          <div className="diffList">
            <h4>Findings added</h4>
            {diff.findings_added.length === 0 ? (
              <div className="diffRow">None</div>
            ) : (
              diff.findings_added.map((f) => (
                <div key={f.finding_id} className="diffRow added">
                  ADDED — {f.primitive} ({f.function}) at {f.path}
                  {f.line ? `:${f.line}` : ""}
                </div>
              ))
            )}
          </div>

          <div className="diffList">
            <h4>Quantum priority changes</h4>
            {diff.priority_changes.length === 0 ? (
              <div className="diffRow">None</div>
            ) : (
              diff.priority_changes.map((p) => (
                <div key={p.finding_id} className="diffRow">
                  {p.finding_id}: <span className={`priority ${p.before_priority}`}>{p.before_priority}</span>{" "}
                  ({p.before_score}) → <span className={`priority ${p.after_priority}`}>{p.after_priority}</span>{" "}
                  ({p.after_score})
                </div>
              ))
            )}
          </div>

          <div className="diffList">
            <h4>CBOM component changes</h4>
            <div className="diffRow removed">{diff.cbom_diff.summary.added} added</div>
            <div className="diffRow added">{diff.cbom_diff.summary.removed} removed</div>
            <div className="diffRow">{diff.cbom_diff.summary.unchanged} unchanged</div>
          </div>
        </>
      )}
    </main>
  );
}

export default function DiffPage() {
  return (
    <Suspense
      fallback={
        <main className="pageWrap">
          <Loading label="Loading…" />
        </main>
      }
    >
      <DiffContent />
    </Suspense>
  );
}
