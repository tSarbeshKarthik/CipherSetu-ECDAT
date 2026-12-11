// Thin typed client over the CipherSetu ECDAT API. No business logic lives here --
// every value shown in the UI is a real backend field. If an endpoint doesn't exist
// yet, the caller must render "unavailable", never invent a number.

import type {
  BusinessContextInput,
  CapabilityReport,
  DemoSeedResult,
  JobStatus,
  PersistedScan,
  PolicyResult,
  PqcCapabilityReport,
  Project,
  ProjectDetail,
  ScanDiff,
  ScanResponse,
} from "./types";

export const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000";

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, init);
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body && typeof body.detail === "string") detail = body.detail;
    } catch {
      // response body wasn't JSON -- keep the generic message
    }
    throw new ApiError(detail, res.status);
  }
  return res.json() as Promise<T>;
}

// ---------------------------------------------------------------------------
// System / capability health
// ---------------------------------------------------------------------------

export function getCapabilities(): Promise<CapabilityReport> {
  return request<CapabilityReport>("/api/v1/system/capabilities");
}

// ---------------------------------------------------------------------------
// Projects
// ---------------------------------------------------------------------------

export function listProjects(): Promise<{ projects: Project[] }> {
  return request("/api/v1/projects");
}

export function createProject(name: string): Promise<Project> {
  return request("/api/v1/projects", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name }),
  });
}

export function getProject(projectId: string): Promise<ProjectDetail> {
  return request(`/api/v1/projects/${encodeURIComponent(projectId)}`);
}

export function getProjectScanHistory(
  projectId: string,
): Promise<{ project_id: string; scans: ProjectDetail["scans"] }> {
  return request(`/api/v1/projects/${encodeURIComponent(projectId)}/scans`);
}

// ---------------------------------------------------------------------------
// Scan submission (persisted, background-job-backed)
// ---------------------------------------------------------------------------

function businessContextForm(
  file: File,
  businessContext: BusinessContextInput,
  quantumHorizonYears: number,
): FormData {
  const fd = new FormData();
  fd.append("file", file);
  fd.append("quantum_horizon_years", String(quantumHorizonYears));
  fd.append("business_context_json", JSON.stringify(businessContext));
  return fd;
}

export function submitProjectScan(
  projectId: string,
  file: File,
  businessContext: BusinessContextInput,
  quantumHorizonYears: number,
): Promise<{ scan_id: string; status: "QUEUED" }> {
  return request(`/api/v1/projects/${encodeURIComponent(projectId)}/scans`, {
    method: "POST",
    body: businessContextForm(file, businessContext, quantumHorizonYears),
  });
}

export function submitRescan(
  projectId: string,
  file: File,
  businessContext: BusinessContextInput,
  quantumHorizonYears: number,
): Promise<{ scan_id: string; status: "QUEUED" }> {
  return request(`/api/v1/projects/${encodeURIComponent(projectId)}/rescan`, {
    method: "POST",
    body: businessContextForm(file, businessContext, quantumHorizonYears),
  });
}

export function getScanStatus(scanId: string): Promise<JobStatus> {
  return request(`/api/v1/scans/${encodeURIComponent(scanId)}/status`);
}

export function getScanResult(scanId: string): Promise<PersistedScan> {
  return request(`/api/v1/scans/${encodeURIComponent(scanId)}/result`);
}

export function getScanPolicy(scanId: string, minConfidence = 0.8): Promise<PolicyResult> {
  return request(
    `/api/v1/scans/${encodeURIComponent(scanId)}/policy?min_confidence=${minConfidence}`,
  );
}

export function getScanDiff(beforeScanId: string, afterScanId: string): Promise<ScanDiff> {
  const params = new URLSearchParams({ before_scan_id: beforeScanId, after_scan_id: afterScanId });
  return request(`/api/v1/scans/diff?${params.toString()}`);
}

// ---------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------

export function exportUrl(scanId: string, kind: "cbom" | "sarif" | "report"): string {
  return `${API_BASE}/api/v1/scans/${encodeURIComponent(scanId)}/export/${kind}`;
}

export async function fetchExport(
  scanId: string,
  kind: "cbom" | "sarif" | "report",
): Promise<Record<string, unknown>> {
  return request(`/api/v1/scans/${encodeURIComponent(scanId)}/export/${kind}`);
}

export function downloadJson(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// ---------------------------------------------------------------------------
// Ephemeral quick-scan (unpersisted, original synchronous flow)
// ---------------------------------------------------------------------------

export function quickScan(
  file: File,
  businessContext: BusinessContextInput,
  quantumHorizonYears: number,
): Promise<ScanResponse> {
  return request("/api/v1/scans/archive", {
    method: "POST",
    body: businessContextForm(file, businessContext, quantumHorizonYears),
  });
}

// ---------------------------------------------------------------------------
// National demo (controlled demo data only -- see app/main.py POST /api/v1/demo/seed)
// ---------------------------------------------------------------------------

export function seedNationalDemo(): Promise<DemoSeedResult> {
  return request("/api/v1/demo/seed", { method: "POST" });
}

// ---------------------------------------------------------------------------
// PQC Migration Lab
// ---------------------------------------------------------------------------

export function getPqcCapability(): Promise<PqcCapabilityReport> {
  return request("/api/v1/pqc/capability");
}

// ---------------------------------------------------------------------------
// Stateless CBOM validation (used by the unsaved quick-scan flow, which has no
// persisted cbom_valid field of its own)
// ---------------------------------------------------------------------------

export function validateCbomDocument(
  cbom: Record<string, unknown>,
): Promise<{ valid: boolean; errors: string[] }> {
  return request("/api/v1/cbom/validate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(cbom),
  });
}
