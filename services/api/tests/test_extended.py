from pathlib import Path
import io, tarfile

from app.dependency import scan_dependencies
from app.binary import scan_binaries
from app.container_scan import scan_container_archives
from app.models import BusinessContext, CryptoFinding, EvidenceSource, QuantumStatus
from app.risk import score_findings
from app.recommendations import recommend


def test_dependency_detection(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("fastapi==0.116\ncryptography==45.0.0\n")
    findings = scan_dependencies(tmp_path)
    assert any(f.library == "cryptography" for f in findings)


def test_binary_symbol_detection(tmp_path: Path):
    p = tmp_path / "service.bin"
    p.write_bytes(b"\x7fELF" + b"X" * 32 + b"EVP_PKEY_RSA" + b"Y" * 10 + b"EVP_sha256")
    findings = scan_binaries(tmp_path)
    primitives = {f.primitive for f in findings}
    assert "RSA" in primitives
    assert "SHA-256" in primitives


def test_container_package_detection(tmp_path: Path):
    tar_path = tmp_path / "image.tar"
    with tarfile.open(tar_path, "w") as tf:
        data = b"Package: openssl\nVersion: 3.0.0\n"
        info = tarfile.TarInfo("var/lib/dpkg/status")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    findings = scan_container_archives(tmp_path)
    assert any(f.library == "OpenSSL" for f in findings)


def test_mosca_risk_and_recommendation():
    f = CryptoFinding(
        finding_id="x", path="a.py", line=1, primitive="RSA", function="public-key encryption",
        confidence=0.99, evidence="rsa", provenance=[EvidenceSource.AST], quantum_status=QuantumStatus.VULNERABLE
    )
    ctx = BusinessContext(data_sensitivity="critical", data_lifetime_years=15, business_criticality="critical", migration_time_years=3, internet_exposed=True, compliance_required=True)
    risks = score_findings([f], ctx, quantum_horizon_years=10)
    assert risks[0].priority == "P0"
    assert risks[0].mosca_at_risk is True
    assert risks[0].harvest_now_decrypt_later is True
    recs = recommend([f])
    assert recs and "ML-KEM" in recs[0].candidate
