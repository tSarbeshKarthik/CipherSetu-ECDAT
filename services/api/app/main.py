from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
from uuid import uuid4

from contextlib import asynccontextmanager

from fastapi import Body, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from . import jobs, persistence
from .capability import capability_report
from .cbom_validate import CbomValidationUnavailable, validate_cbom
from .change_control import diff_cbom, evaluate_policy
from .demo_seed import DemoFixtureMissing, seed_national_demo
from .models import BusinessContext, CryptoFinding, RiskResult, ScanResponse
from .orchestrator import scan_tree
from .pqc_lab import pqc_capability
from .reporting import markdown_report
from .sarif import build_sarif
from .security import UnsafeArchive, safe_extract_zip


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    persistence.init_db()
    yield


app = FastAPI(
    title="CipherSetu ECDAT API",
    version="1.0.0-dev",
    description="Evidence-backed cryptographic discovery, CBOM analytics and post-quantum migration intelligence for SIH 2026 PS 26164.",
    lifespan=_lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# SYSTEM
# ---------------------------------------------------------------------------

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "ciphersetu-api", "version": "1.0.0-dev"}


@app.get("/api/v1/system/capabilities")
def system_capabilities() -> dict:
    """Real, per-request capability health (see app/capability.py) -- not a static
    hand-written list of what the codebase theoretically supports."""
    return capability_report()


@app.get("/api/v1/capabilities")
def capabilities_legacy() -> dict:
    """Preserved for existing frontend callers; now backed by the real health check."""
    report = capability_report()
    available = {c["name"] for c in report["capabilities"] if c["status"] != "UNAVAILABLE"}
    return {
        "source_languages": ["Python", "Java", "C", "C++"],
        "dependency_manifests": ["requirements.txt", "package.json", "package-lock.json", "pom.xml", "Gradle", "go.mod"],
        "binary_formats": ["ELF", "PE", "JAR/WAR", "shared libraries"] if "lief" in available else ["heuristic byte/string scan only (LIEF unavailable)"],
        "container_formats": ["docker-save TAR", "OCI Image Layout (directory or tar-wrapped)", "legacy text-hint fallback for other tars"],
        "certificate_material": ["PEM", "CRT", "CER", "DER", "P12/PFX metadata hints", "KEY"],
        "outputs": ["CycloneDX 1.6 CBOM (schema-validated)", "asset graph", "quantum risk", "Mosca analysis", "PQC/hybrid recommendations", "SARIF 2.1.0"],
        "execution_policy": "static-only; scanned application code and container image content are never executed",
        "capability_health": report,
    }


# ---------------------------------------------------------------------------
# PROJECTS
# ---------------------------------------------------------------------------

@app.post("/api/v1/projects")
def create_project(payload: dict = Body(...)) -> dict:
    name = payload.get("name")
    if not name:
        raise HTTPException(status_code=400, detail="name is required")
    project = jobs.create_project(name)
    return {"project_id": project.id, "name": project.name, "created_at": project.created_at.isoformat()}


@app.get("/api/v1/projects")
def list_projects() -> dict:
    session = persistence.get_session()
    try:
        rows = session.query(persistence.Project).order_by(persistence.Project.created_at.asc()).all()
        return {"projects": [{"project_id": p.id, "name": p.name, "created_at": p.created_at.isoformat()} for p in rows]}
    finally:
        session.close()


@app.get("/api/v1/projects/{project_id}")
def get_project(project_id: str) -> dict:
    session = persistence.get_session()
    try:
        project = session.get(persistence.Project, project_id)
        if project is None:
            raise HTTPException(status_code=404, detail="project not found")
        return {
            "project_id": project.id, "name": project.name, "created_at": project.created_at.isoformat(),
            "scans": jobs.list_project_scans(project_id),
        }
    finally:
        session.close()


# ---------------------------------------------------------------------------
# SCANS (synchronous, unpersisted -- preserved exactly for existing callers)
# ---------------------------------------------------------------------------

@app.post("/api/v1/scans/archive", response_model=ScanResponse)
async def scan_archive(
    file: UploadFile = File(...),
    business_context_json: str | None = Form(default=None),
    quantum_horizon_years: float = Form(default=10),
) -> ScanResponse:
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Upload a .zip archive")
    if not 1 <= quantum_horizon_years <= 50:
        raise HTTPException(status_code=400, detail="quantum_horizon_years must be between 1 and 50")

    context = BusinessContext()
    if business_context_json:
        try:
            context = BusinessContext.model_validate(json.loads(business_context_json))
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid business_context_json") from exc

    scan_id = f"scan-{uuid4().hex[:12]}"
    with tempfile.TemporaryDirectory(prefix="ciphersetu-") as tmp:
        tmp_path = Path(tmp)
        upload_path = tmp_path / "input.zip"
        extracted = tmp_path / "extracted"
        extracted.mkdir()
        with upload_path.open("wb") as destination:
            shutil.copyfileobj(file.file, destination)
        try:
            safe_extract_zip(upload_path, extracted)
        except UnsafeArchive as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid ZIP archive") from exc

        response = scan_tree(extracted, Path(file.filename).stem, context, quantum_horizon_years)
        response.scan_id = scan_id
        return response


# ---------------------------------------------------------------------------
# SCANS (persisted, background-job-backed project scans / history / rescan)
# ---------------------------------------------------------------------------

async def _extract_upload_to_new_dir(file: UploadFile) -> Path:
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Upload a .zip archive")
    work_root = Path(tempfile.mkdtemp(prefix="ciphersetu-job-"))
    upload_path = work_root / "input.zip"
    extracted = work_root / "extracted"
    extracted.mkdir()
    with upload_path.open("wb") as destination:
        shutil.copyfileobj(file.file, destination)
    try:
        safe_extract_zip(upload_path, extracted)
    except UnsafeArchive as exc:
        shutil.rmtree(work_root, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        shutil.rmtree(work_root, ignore_errors=True)
        raise HTTPException(status_code=400, detail="Invalid ZIP archive") from exc
    upload_path.unlink(missing_ok=True)
    return extracted


@app.post("/api/v1/projects/{project_id}/scans")
async def create_project_scan(
    project_id: str,
    file: UploadFile = File(...),
    business_context_json: str | None = Form(default=None),
    quantum_horizon_years: float = Form(default=10),
) -> dict:
    session = persistence.get_session()
    try:
        if session.get(persistence.Project, project_id) is None:
            raise HTTPException(status_code=404, detail="project not found")
    finally:
        session.close()

    context = BusinessContext()
    if business_context_json:
        try:
            context = BusinessContext.model_validate(json.loads(business_context_json))
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid business_context_json") from exc

    extracted = await _extract_upload_to_new_dir(file)
    scan_id = jobs.submit_scan_job(project_id, extracted, context, quantum_horizon_years)
    return {"scan_id": scan_id, "status": "QUEUED"}


@app.get("/api/v1/scans/{scan_id}/status")
def scan_status(scan_id: str) -> dict:
    status = jobs.get_job_status(scan_id)
    if status is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return status


@app.get("/api/v1/scans/{scan_id}/result")
def scan_result(scan_id: str) -> dict:
    result = jobs.get_scan_result(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return result


@app.get("/api/v1/projects/{project_id}/scans")
def project_scan_history(project_id: str) -> dict:
    session = persistence.get_session()
    try:
        if session.get(persistence.Project, project_id) is None:
            raise HTTPException(status_code=404, detail="project not found")
    finally:
        session.close()
    return {"project_id": project_id, "scans": jobs.list_project_scans(project_id)}


@app.post("/api/v1/projects/{project_id}/rescan")
async def rescan_project(
    project_id: str,
    file: UploadFile = File(...),
    business_context_json: str | None = Form(default=None),
    quantum_horizon_years: float = Form(default=10),
) -> dict:
    """Submit a new scan for a project, intended for comparison against a prior scan
    via /api/v1/scans/diff -- proves whether remediation reduced risk (HANDOFF gap)."""
    return await create_project_scan(project_id, file, business_context_json, quantum_horizon_years)


@app.get("/api/v1/scans/diff")
def scans_diff(before_scan_id: str, after_scan_id: str) -> dict:
    before = jobs.get_scan_result(before_scan_id)
    after = jobs.get_scan_result(after_scan_id)
    if before is None or after is None:
        raise HTTPException(status_code=404, detail="one or both scans not found")
    if before["status"] != "COMPLETED" or after["status"] != "COMPLETED":
        raise HTTPException(status_code=409, detail="both scans must be COMPLETED to diff")

    cbom_delta = diff_cbom(before["cbom"], after["cbom"])
    before_findings = {f["finding_id"]: f for f in before["findings"]}
    after_findings = {f["finding_id"]: f for f in after["findings"]}
    added_ids = after_findings.keys() - before_findings.keys()
    removed_ids = before_findings.keys() - after_findings.keys()

    before_risk = {r["finding_id"]: r for r in before["risk"]}
    after_risk = {r["finding_id"]: r for r in after["risk"]}
    priority_changes = []
    for fid in before_risk.keys() & after_risk.keys():
        if before_risk[fid]["quantum_priority"] != after_risk[fid]["quantum_priority"]:
            priority_changes.append({
                "finding_id": fid,
                "before_priority": before_risk[fid]["quantum_priority"],
                "after_priority": after_risk[fid]["quantum_priority"],
                "before_score": before_risk[fid]["quantum_migration_score"],
                "after_score": after_risk[fid]["quantum_migration_score"],
            })

    return {
        "before_scan_id": before_scan_id,
        "after_scan_id": after_scan_id,
        "findings_added": [after_findings[i] for i in sorted(added_ids)],
        "findings_removed": [before_findings[i] for i in sorted(removed_ids)],
        "priority_changes": priority_changes,
        "cbom_diff": cbom_delta,
        "summary": {
            "findings_added": len(added_ids),
            "findings_removed": len(removed_ids),
            "priority_changes": len(priority_changes),
            "cbom_components_added": cbom_delta["summary"]["added"],
            "cbom_components_removed": cbom_delta["summary"]["removed"],
        },
    }


# ---------------------------------------------------------------------------
# RESULTS (per-field access into a persisted scan)
# ---------------------------------------------------------------------------

def _get_completed_scan(scan_id: str) -> dict:
    result = jobs.get_scan_result(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail="scan not found")
    if result["status"] != "COMPLETED":
        raise HTTPException(status_code=409, detail=f"scan is {result['status']}, not COMPLETED")
    return result


@app.get("/api/v1/scans/{scan_id}/findings")
def scan_findings(scan_id: str) -> dict:
    return {"findings": _get_completed_scan(scan_id)["findings"]}


@app.get("/api/v1/scans/{scan_id}/graph")
def scan_graph(scan_id: str) -> dict:
    return _get_completed_scan(scan_id)["graph"]


@app.get("/api/v1/scans/{scan_id}/risk")
def scan_risk(scan_id: str) -> dict:
    return {"risk": _get_completed_scan(scan_id)["risk"]}


@app.get("/api/v1/scans/{scan_id}/recommendations")
def scan_recommendations(scan_id: str) -> dict:
    return {"recommendations": _get_completed_scan(scan_id)["recommendations"]}


@app.get("/api/v1/scans/{scan_id}/policy")
def scan_policy(scan_id: str, min_confidence: float = 0.80) -> dict:
    scan = _get_completed_scan(scan_id)
    findings = [CryptoFinding.model_validate(f) for f in scan["findings"]]
    risk_results = [RiskResult.model_validate(r) for r in scan["risk"]]
    return evaluate_policy(findings, min_confidence=min_confidence, risk_results=risk_results, cbom_valid=scan["cbom_valid"])


# ---------------------------------------------------------------------------
# EXPORT
# ---------------------------------------------------------------------------

@app.get("/api/v1/scans/{scan_id}/export/cbom")
def export_cbom(scan_id: str) -> dict:
    return _get_completed_scan(scan_id)["cbom"]


@app.get("/api/v1/scans/{scan_id}/export/sarif")
def export_sarif(scan_id: str) -> dict:
    scan = _get_completed_scan(scan_id)
    findings = [CryptoFinding.model_validate(f) for f in scan["findings"]]
    risk_results = {r["finding_id"]: RiskResult.model_validate(r) for r in scan["risk"]}
    return build_sarif(findings, risk_results, tool_version=scan["engine_version"])


@app.get("/api/v1/scans/{scan_id}/export/report")
def export_report_json(scan_id: str) -> dict:
    return _get_completed_scan(scan_id)


# ---------------------------------------------------------------------------
# Stateless utility endpoints preserved from the prior build
# ---------------------------------------------------------------------------

@app.post("/api/v1/cbom/diff")
def cbom_diff(payload: dict = Body(...)) -> dict:
    before = payload.get("before") or {}
    after = payload.get("after") or {}
    return diff_cbom(before, after)


@app.post("/api/v1/cbom/validate")
def cbom_validate_endpoint(payload: dict = Body(...)) -> dict:
    try:
        ok, errors = validate_cbom(payload)
    except CbomValidationUnavailable as exc:
        raise HTTPException(status_code=503, detail=f"CBOM validator unavailable: {exc}") from exc
    return {"valid": ok, "errors": errors}


@app.post("/api/v1/policy/evaluate")
def policy_evaluate(payload: dict = Body(...)) -> dict:
    try:
        findings = [CryptoFinding.model_validate(x) for x in payload.get("findings", [])]
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid findings payload") from exc
    risk_results = None
    if payload.get("risk"):
        try:
            risk_results = [RiskResult.model_validate(x) for x in payload["risk"]]
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid risk payload") from exc
    return evaluate_policy(
        findings,
        fail_on_new_quantum_vulnerable=bool(payload.get("fail_on_new_quantum_vulnerable", True)),
        min_confidence=float(payload.get("min_confidence", 0.80)),
        risk_results=risk_results,
        cbom_valid=payload.get("cbom_valid"),
        fail_on_classically_broken=bool(payload.get("fail_on_classically_broken", True)),
        fail_on_invalid_cbom=bool(payload.get("fail_on_invalid_cbom", True)),
    )


@app.post("/api/v1/report/markdown")
def report_markdown(scan: ScanResponse = Body(...)) -> dict[str, str]:
    return {"markdown": markdown_report(scan)}


# ---------------------------------------------------------------------------
# National demo (controlled demo data only -- see app/demo_seed.py)
# ---------------------------------------------------------------------------

@app.post("/api/v1/demo/seed")
def demo_seed() -> dict:
    """Loads the repository's own samples/national_demo fixture as a new scan under
    a project explicitly labelled CONTROLLED DEMO DATA. Never generates or accepts
    arbitrary data -- this exists solely to make the judge demo reliable."""
    try:
        return seed_national_demo()
    except DemoFixtureMissing as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# PQC Migration Lab
# ---------------------------------------------------------------------------

@app.get("/api/v1/pqc/capability")
def pqc_capability_endpoint() -> dict:
    """Real local PQC benchmarking capability + NIST standards-defined object sizes.
    NO FAKE BENCHMARKS: `measured` is only ever populated from an actual local run;
    see app/pqc_lab.py."""
    return pqc_capability()
