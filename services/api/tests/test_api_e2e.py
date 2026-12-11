from __future__ import annotations

import io
import time
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
client.__enter__()  # trigger FastAPI startup event (persistence.init_db()) once for this module

NATIONAL_DEMO = Path(__file__).resolve().parents[3] / "samples" / "national_demo"


def _zip_of(path: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for f in path.rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(path))
    return buf.getvalue()


def _await_completed(scan_id: str, timeout: float = 15.0) -> dict:
    start = time.time()
    while time.time() - start < timeout:
        resp = client.get(f"/api/v1/scans/{scan_id}/status")
        assert resp.status_code == 200
        if resp.json()["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
            return resp.json()
        time.sleep(0.05)
    raise TimeoutError("scan did not complete in time")


def test_health_and_system_capabilities():
    assert client.get("/health").json()["status"] == "ok"
    caps = client.get("/api/v1/system/capabilities").json()
    assert caps["overall"] in ("AVAILABLE", "DEGRADED", "UNAVAILABLE")
    assert any(c["name"] == "cyclonedx_validator" for c in caps["capabilities"])


def test_full_project_scan_lifecycle():
    project = client.post("/api/v1/projects", json={"name": "e2e-test-project"}).json()
    project_id = project["project_id"]

    archive_bytes = _zip_of(NATIONAL_DEMO)
    resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("national_demo.zip", archive_bytes, "application/zip")},
        data={"quantum_horizon_years": "10"},
    )
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]

    status = _await_completed(scan_id)
    assert status["status"] == "COMPLETED"

    result = client.get(f"/api/v1/scans/{scan_id}/result").json()
    assert result["summary"]["findings"] == 15
    assert result["cbom_valid"] is True

    findings = client.get(f"/api/v1/scans/{scan_id}/findings").json()["findings"]
    assert len(findings) == 15

    graph = client.get(f"/api/v1/scans/{scan_id}/graph").json()
    assert graph

    risk = client.get(f"/api/v1/scans/{scan_id}/risk").json()["risk"]
    assert len(risk) == 15

    policy = client.get(f"/api/v1/scans/{scan_id}/policy").json()
    assert policy["status"] == "fail"  # RSA in national_demo

    cbom = client.get(f"/api/v1/scans/{scan_id}/export/cbom").json()
    assert cbom["bomFormat"] == "CycloneDX"

    sarif = client.get(f"/api/v1/scans/{scan_id}/export/sarif").json()
    assert sarif["version"] == "2.1.0"

    history = client.get(f"/api/v1/projects/{project_id}/scans").json()
    assert len(history["scans"]) == 1
    assert history["scans"][0]["scan_id"] == scan_id


def test_rescan_and_diff_reflect_remediation(tmp_path):
    project = client.post("/api/v1/projects", json={"name": "e2e-diff-project"}).json()
    project_id = project["project_id"]

    vulnerable_tree = tmp_path / "vuln"
    vulnerable_tree.mkdir()
    (vulnerable_tree / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    )
    scan_1 = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("vuln.zip", _zip_of(vulnerable_tree), "application/zip")},
    ).json()["scan_id"]
    _await_completed(scan_1)

    remediated_tree = tmp_path / "fixed"
    remediated_tree.mkdir()
    (remediated_tree / "app.py").write_text("print('migrated to ML-KEM elsewhere, nothing quantum-vulnerable here')\n")
    scan_2 = client.post(
        f"/api/v1/projects/{project_id}/rescan",
        files={"file": ("fixed.zip", _zip_of(remediated_tree), "application/zip")},
    ).json()["scan_id"]
    _await_completed(scan_2)

    diff = client.get("/api/v1/scans/diff", params={"before_scan_id": scan_1, "after_scan_id": scan_2}).json()
    assert diff["summary"]["findings_removed"] >= 1
    assert diff["summary"]["findings_added"] == 0


def test_scan_not_found_returns_404():
    assert client.get("/api/v1/scans/does-not-exist/status").status_code == 404
    assert client.get("/api/v1/scans/does-not-exist/result").status_code == 404


def test_project_not_found_returns_404():
    assert client.get("/api/v1/projects/does-not-exist").status_code == 404


def test_cbom_validate_endpoint():
    valid = {"bomFormat": "CycloneDX", "specVersion": "1.6"}
    resp = client.post("/api/v1/cbom/validate", json=valid)
    assert resp.status_code == 200
    assert resp.json()["valid"] is True

    invalid = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "not-a-real-type", "name": "x"}]}
    resp2 = client.post("/api/v1/cbom/validate", json=invalid)
    assert resp2.json()["valid"] is False
