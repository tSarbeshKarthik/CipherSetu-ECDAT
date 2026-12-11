"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { getProject, submitProjectScan } from "../../../lib/api";
import type { BusinessContextInput, ProjectDetail } from "../../../lib/types";
import { JobStatusPill } from "../../../components/CapabilityHealthPanel";
import NewScanForm from "../../../components/NewScanForm";
import { EmptyState, ErrorBanner, Loading } from "../../../components/States";

export default function ProjectDetailPage() {
  const params = useParams<{ id: string }>();
  const projectId = params.id;
  const router = useRouter();
  const [project, setProject] = useState<ProjectDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [compareSelection, setCompareSelection] = useState<string[]>([]);

  const refresh = useCallback(() => {
    getProject(projectId)
      .then(setProject)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load project"));
  }, [projectId]);

  useEffect(refresh, [refresh]);

  async function handleSubmit(file: File, context: BusinessContextInput, horizon: number) {
    const { scan_id } = await submitProjectScan(projectId, file, context, horizon);
    router.push(`/scans/${scan_id}`);
  }

  function toggleCompare(scanId: string) {
    setCompareSelection((prev) => {
      if (prev.includes(scanId)) return prev.filter((id) => id !== scanId);
      if (prev.length >= 2) return [prev[1], scanId];
      return [...prev, scanId];
    });
  }

  if (error) {
    return (
      <main className="pageWrap">
        <ErrorBanner message={error} />
      </main>
    );
  }

  if (!project) {
    return (
      <main className="pageWrap">
        <Loading label="Loading project…" />
      </main>
    );
  }

  const sortedScans = [...project.scans].sort((a, b) =>
    (b.created_at ?? "").localeCompare(a.created_at ?? ""),
  );

  return (
    <main className="pageWrap">
      <div className="breadcrumb">
        <Link href="/">Projects</Link> / {project.name}
      </div>
      <div className="pageHeader">
        <div>
          <h1>{project.name}</h1>
          <p>
            {project.scans.length} scan{project.scans.length === 1 ? "" : "s"} · created{" "}
            {new Date(project.created_at).toLocaleString()}
          </p>
        </div>
        {compareSelection.length === 2 && (
          <button
            className="btn"
            onClick={() =>
              router.push(`/diff?before=${compareSelection[1]}&after=${compareSelection[0]}`)
            }
          >
            Compare selected scans
          </button>
        )}
      </div>

      <div className="workspace" style={{ padding: 0, marginBottom: 32 }}>
        <div>
          <h3 style={{ marginTop: 0 }}>Scan history</h3>
          {sortedScans.length === 0 ? (
            <EmptyState
              title="No scans yet"
              body="Submit a scan using the form to the right to start this project's history."
            />
          ) : (
            <div className="diffList">
              {sortedScans.map((s) => (
                <div key={s.scan_id} className="diffRow" style={{ display: "flex", alignItems: "center", gap: 12 }}>
                  <input
                    type="checkbox"
                    checked={compareSelection.includes(s.scan_id)}
                    onChange={() => toggleCompare(s.scan_id)}
                    aria-label={`Select scan ${s.scan_id} for comparison`}
                  />
                  <JobStatusPill status={s.status} />
                  <Link href={`/scans/${s.scan_id}`} style={{ flex: 1 }}>
                    {s.scan_id}
                  </Link>
                  <span className="loadingLine">
                    {s.created_at ? new Date(s.created_at).toLocaleString() : "unknown time"}
                  </span>
                </div>
              ))}
            </div>
          )}
          <p className="loadingLine">Select two scans (checkboxes) to compare before/after remediation.</p>
        </div>

        <aside className="explainPanel">
          <h3 style={{ marginTop: 0 }}>New / rescan</h3>
          <NewScanForm onSubmit={handleSubmit} submitLabel="Submit scan" />
        </aside>
      </div>
    </main>
  );
}
