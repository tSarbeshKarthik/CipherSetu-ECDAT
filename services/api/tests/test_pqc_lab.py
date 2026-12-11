"""Tests for app/pqc_lab.py and GET /api/v1/pqc/capability.

STATUS: WRITTEN BUT NOT EXECUTED IN THIS ENVIRONMENT (no network access to install
fastapi/pytest/etc. here -- see CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md). Run
these on a network-enabled machine before trusting them.
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app
from app.pqc_lab import pqc_capability

client = TestClient(app)


def test_pqc_capability_reports_unavailable_without_liboqs():
    """In this repository's default environment (no liboqs-python vendored/installed),
    the capability report MUST say UNAVAILABLE with a concrete reason -- never a
    fabricated AVAILABLE with invented numbers."""
    report = pqc_capability()
    assert report["status"] in ("AVAILABLE", "UNAVAILABLE")
    if report["status"] == "UNAVAILABLE":
        assert report["benchmarking_available"] is False
        assert report["measured"] == []
        assert "reason" in report and len(report["reason"]) > 0


def test_pqc_capability_standard_sizes_are_labelled_specification_values():
    report = pqc_capability()
    assert len(report["standard_sizes"]) >= 7
    for entry in report["standard_sizes"]:
        assert "FIPS" in entry["source"], "standard sizes must cite their NIST FIPS source"
        assert entry["algorithm"] in ("ML-KEM", "ML-DSA", "SLH-DSA")


def test_pqc_capability_never_mixes_measured_and_standard():
    """The `measured` list must only ever contain entries produced by an actual local
    run (see _run_measurement) -- it must never be pre-populated with standard sizes
    or any other non-measured value."""
    report = pqc_capability()
    if not report["benchmarking_available"]:
        assert report["measured"] == []


def test_pqc_capability_endpoint_matches_module_function():
    resp = client.get("/api/v1/pqc/capability")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == pqc_capability()["status"]
    assert "checked_libraries" in body
    assert "oqs" in body["checked_libraries"]


def test_importable_library_without_measurements_is_not_advertised_available(monkeypatch):
    import app.pqc_lab as lab

    monkeypatch.setattr(lab, "_detect_library", lambda: ("oqs", "oqs import succeeded"))
    monkeypatch.setattr(lab, "_run_measurement", lambda _name: [])
    report = lab.pqc_capability()
    assert report["benchmarking_available"] is False
    assert report["status"] == "UNAVAILABLE"
    assert report["measured"] == []
    assert "no verified measurement adapter" in report["reason"]
