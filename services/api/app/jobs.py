"""Background scan job execution.

A simple, dependency-free (stdlib threading) job runner: no Redis/Celery/message
broker required, so this works in a fully air-gapped deployment out of the box.
Jobs are persisted (see app/persistence.py) so status/results survive process
restarts once written; execution itself does not survive a process restart
mid-job (an in-flight job on restart would need to be re-submitted -- documented
as a known limitation below, not hidden).

States: QUEUED -> RUNNING -> COMPLETED | FAILED. CANCELLED is supported only
while a job is still QUEUED (cooperative cancellation of a already-RUNNING
synchronous scan is not implemented -- scans are currently fast enough that this
is a reasonable bound, but it is a real limitation for very large repositories).
"""
from __future__ import annotations

import json
import shutil
import tempfile
import threading
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import persistence
from .capability import capability_report
from .cbom_validate import CbomValidationUnavailable, validate_cbom
from .models import BusinessContext
from .orchestrator import scan_tree

_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="ciphersetu-scan")
_CANCELLED_LOCK = threading.Lock()
_CANCELLED_QUEUED: set[str] = set()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def create_project(name: str) -> persistence.Project:
    session = persistence.get_session()
    try:
        project = persistence.Project(name=name)
        session.add(project)
        session.commit()
        session.refresh(project)
        return project
    finally:
        session.close()


def submit_scan_job(
    project_id: str,
    root_dir: Path,
    business_context: BusinessContext,
    quantum_horizon_years: float,
    input_type: str = "upload",
    cleanup_root_after: bool = True,
) -> str:
    """Create a QUEUED Scan + ScanJob row and submit execution to the thread pool.
    Returns the scan_id immediately (non-blocking)."""
    session = persistence.get_session()
    try:
        scan = persistence.Scan(
            project_id=project_id,
            status="QUEUED",
            input_type=input_type,
            business_context_json=json.dumps(business_context.model_dump()),
            quantum_horizon_years=quantum_horizon_years,
        )
        session.add(scan)
        session.commit()
        session.refresh(scan)
        job = persistence.ScanJob(scan_id=scan.id, status="QUEUED")
        session.add(job)
        session.commit()
        scan_id = scan.id
    finally:
        session.close()

    _EXECUTOR.submit(
        _run_job, scan_id, root_dir, business_context, quantum_horizon_years, cleanup_root_after,
    )
    return scan_id


def cancel_job(scan_id: str) -> bool:
    """Best-effort cancellation: only effective while the job is still QUEUED."""
    with _CANCELLED_LOCK:
        _CANCELLED_QUEUED.add(scan_id)
    session = persistence.get_session()
    try:
        scan = session.query(persistence.Scan).filter_by(id=scan_id).one_or_none()
        if scan is None:
            return False
        job = session.query(persistence.ScanJob).filter_by(scan_id=scan_id).one_or_none()
        if job is None or job.status != "QUEUED":
            return False
        job.status = "CANCELLED"
        scan.status = "CANCELLED"
        session.commit()
        return True
    finally:
        session.close()


def _run_job(
    scan_id: str,
    root_dir: Path,
    business_context: BusinessContext,
    quantum_horizon_years: float,
    cleanup_root_after: bool,
) -> None:
    with _CANCELLED_LOCK:
        if scan_id in _CANCELLED_QUEUED:
            _CANCELLED_QUEUED.discard(scan_id)
            return

    session = persistence.get_session()
    try:
        job = session.query(persistence.ScanJob).filter_by(scan_id=scan_id).one_or_none()
        scan = session.query(persistence.Scan).filter_by(id=scan_id).one_or_none()
        if job is None or scan is None or job.status == "CANCELLED":
            return
        job.status = "RUNNING"
        job.started_at = _now()
        scan.status = "RUNNING"
        session.commit()
    finally:
        session.close()

    warnings: list[str] = []
    error: str | None = None
    try:
        cap = capability_report()
        result = scan_tree(
            root_dir, "scan", business_context=business_context,
            quantum_horizon_years=quantum_horizon_years, deterministic_cbom=True,
        )
        try:
            cbom_valid, cbom_errors = validate_cbom(result.cbom)
        except CbomValidationUnavailable as exc:
            cbom_valid, cbom_errors = False, [f"validator unavailable: {exc}"]
            warnings.append(str(exc))

        session = persistence.get_session()
        try:
            scan = session.query(persistence.Scan).filter_by(id=scan_id).one()
            scan.status = "COMPLETED"
            scan.engine_version = cap["engine_version"]
            scan.knowledge_base_version = cap["knowledge_base_version"]
            scan.risk_policy_version = cap["risk_policy_version"]
            scan.capability_snapshot_json = json.dumps(cap)
            scan.summary_json = json.dumps(result.summary.model_dump())
            scan.findings_json = json.dumps([f.model_dump(mode="json") for f in result.findings])
            scan.cbom_json = json.dumps(result.cbom)
            scan.graph_json = json.dumps(result.graph)
            scan.risk_json = json.dumps([r.model_dump(mode="json") for r in result.risk])
            scan.recommendations_json = json.dumps([r.model_dump(mode="json") for r in result.recommendations])
            scan.cbom_valid = cbom_valid
            scan.cbom_validation_errors_json = json.dumps(cbom_errors)

            job = session.query(persistence.ScanJob).filter_by(scan_id=scan_id).one()
            job.status = "COMPLETED"
            job.finished_at = _now()
            job.warnings = warnings
            session.commit()
        finally:
            session.close()
    except Exception:  # noqa: BLE001 - a parser failure on one file should not crash the job;
        # anything reaching here is a genuinely fatal, job-level failure.
        error = traceback.format_exc()
        session = persistence.get_session()
        try:
            scan = session.query(persistence.Scan).filter_by(id=scan_id).one_or_none()
            job = session.query(persistence.ScanJob).filter_by(scan_id=scan_id).one_or_none()
            if scan:
                scan.status = "FAILED"
            if job:
                job.status = "FAILED"
                job.finished_at = _now()
                job.error = error
            session.commit()
        finally:
            session.close()
    finally:
        if cleanup_root_after:
            shutil.rmtree(root_dir, ignore_errors=True)


def get_job_status(scan_id: str) -> dict | None:
    session = persistence.get_session()
    try:
        job = session.query(persistence.ScanJob).filter_by(scan_id=scan_id).one_or_none()
        if job is None:
            return None
        return {
            "scan_id": scan_id,
            "status": job.status,
            "created_at": job.created_at.isoformat() if job.created_at else None,
            "started_at": job.started_at.isoformat() if job.started_at else None,
            "finished_at": job.finished_at.isoformat() if job.finished_at else None,
            "error": job.error,
            "warnings": job.warnings,
        }
    finally:
        session.close()


def get_scan_result(scan_id: str) -> dict | None:
    session = persistence.get_session()
    try:
        scan = session.query(persistence.Scan).filter_by(id=scan_id).one_or_none()
        return scan.as_dict() if scan else None
    finally:
        session.close()


def list_project_scans(project_id: str) -> list[dict]:
    session = persistence.get_session()
    try:
        scans = (
            session.query(persistence.Scan)
            .filter_by(project_id=project_id)
            .order_by(persistence.Scan.created_at.asc())
            .all()
        )
        return [
            {"scan_id": s.id, "status": s.status, "created_at": s.created_at.isoformat() if s.created_at else None}
            for s in scans
        ]
    finally:
        session.close()
