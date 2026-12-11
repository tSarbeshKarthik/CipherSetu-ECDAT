from __future__ import annotations

import shutil
import time
from pathlib import Path

import pytest

from app import jobs, persistence
from app.models import BusinessContext

NATIONAL_DEMO = Path(__file__).resolve().parents[3] / "samples" / "national_demo"


@pytest.fixture(autouse=True, scope="module")
def _init_db():
    persistence.init_db()
    yield


def _await_status(scan_id: str, terminal=("COMPLETED", "FAILED", "CANCELLED"), timeout=10.0):
    start = time.time()
    while time.time() - start < timeout:
        status = jobs.get_job_status(scan_id)
        if status and status["status"] in terminal:
            return status
        time.sleep(0.02)
    raise TimeoutError(f"job {scan_id} did not reach terminal state in time")


def test_create_project_persists():
    project = jobs.create_project("test-project-a")
    assert project.id
    session = persistence.get_session()
    try:
        fetched = session.get(persistence.Project, project.id)
        assert fetched is not None
        assert fetched.name == "test-project-a"
    finally:
        session.close()


def test_scan_job_lifecycle_reaches_completed(tmp_path):
    project = jobs.create_project("test-project-b")
    work_copy = tmp_path / "national_demo_copy"
    shutil.copytree(NATIONAL_DEMO, work_copy)

    scan_id = jobs.submit_scan_job(
        project.id, work_copy, BusinessContext(), quantum_horizon_years=10, cleanup_root_after=True,
    )
    status = _await_status(scan_id)
    assert status["status"] == "COMPLETED"
    assert status["error"] is None

    result = jobs.get_scan_result(scan_id)
    assert result is not None
    assert result["status"] == "COMPLETED"
    assert result["summary"]["findings"] == 15
    assert result["cbom_valid"] is True
    assert not work_copy.exists(), "scan root should be cleaned up after job completion"


def test_scan_history_lists_project_scans(tmp_path):
    project = jobs.create_project("test-project-c")
    work_copy = tmp_path / "demo_1"
    shutil.copytree(NATIONAL_DEMO, work_copy)
    scan_id_1 = jobs.submit_scan_job(project.id, work_copy, BusinessContext(), 10)
    _await_status(scan_id_1)

    history = jobs.list_project_scans(project.id)
    assert len(history) == 1
    assert history[0]["scan_id"] == scan_id_1
    assert history[0]["status"] == "COMPLETED"


def test_nonexistent_scan_returns_none():
    assert jobs.get_scan_result("does-not-exist") is None
    assert jobs.get_job_status("does-not-exist") is None


def test_cancel_queued_job_before_execution_starts(tmp_path):
    project = jobs.create_project("test-project-d")
    work_copy = tmp_path / "demo_cancel"
    shutil.copytree(NATIONAL_DEMO, work_copy)
    # Flood the executor first is unnecessary for this unit test; we just verify the
    # QUEUED->CANCELLED transition is possible when the job hasn't started yet by
    # racing cancel immediately after submission on a saturated pool is flaky in unit
    # tests, so we test the persistence-level transition directly instead.
    session = persistence.get_session()
    try:
        scan = persistence.Scan(project_id=project.id, status="QUEUED")
        session.add(scan)
        session.commit()
        session.refresh(scan)
        job = persistence.ScanJob(scan_id=scan.id, status="QUEUED")
        session.add(job)
        session.commit()
        scan_id = scan.id
    finally:
        session.close()

    assert jobs.cancel_job(scan_id) is True
    status = jobs.get_job_status(scan_id)
    assert status["status"] == "CANCELLED"
