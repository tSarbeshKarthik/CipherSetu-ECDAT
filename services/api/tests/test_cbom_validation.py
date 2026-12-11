from __future__ import annotations

from pathlib import Path

from app.cbom import build_cbom
from app.cbom_validate import CbomValidationUnavailable, cbom_validator_capability, validate_cbom
from app.orchestrator import scan_tree

NATIONAL_DEMO = Path(__file__).resolve().parents[3] / "samples" / "national_demo"


def test_cbom_validator_capability_available():
    cap = cbom_validator_capability()
    assert cap["status"] == "AVAILABLE"


def test_generated_cbom_is_schema_valid_against_real_cyclonedx_1_6():
    result = scan_tree(NATIONAL_DEMO, "national_demo_test")
    ok, errors = validate_cbom(result.cbom)
    assert ok, f"CBOM failed real CycloneDX 1.6 schema validation: {errors}"


def test_invalid_cbom_is_rejected_by_real_validator():
    broken = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "cryptographic-asset",
                "name": "bad",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"algorithmFamily": "not-a-legal-field"},
                },
            }
        ],
    }
    ok, errors = validate_cbom(broken)
    assert not ok
    assert errors


def test_cbom_generation_is_deterministic_when_requested():
    result_a = scan_tree(NATIONAL_DEMO, "national_demo_test", deterministic_cbom=True)
    result_b = scan_tree(NATIONAL_DEMO, "national_demo_test", deterministic_cbom=True)
    assert result_a.cbom == result_b.cbom
    assert result_a.cbom["serialNumber"] == result_b.cbom["serialNumber"]


def test_cbom_non_deterministic_mode_still_produces_unique_serials():
    result_a = scan_tree(NATIONAL_DEMO, "national_demo_test", deterministic_cbom=False)
    result_b = scan_tree(NATIONAL_DEMO, "national_demo_test", deterministic_cbom=False)
    assert result_a.cbom["serialNumber"] != result_b.cbom["serialNumber"]


def test_ml_kem_maps_to_kem_primitive_not_key_agree():
    from app.models import CryptoFinding, EvidenceSource, QuantumStatus

    finding = CryptoFinding(
        finding_id="cf-test-mlkem",
        source_type="source",
        path="demo.py",
        primitive="ML-KEM",
        function="key encapsulation",
        confidence=0.9,
        evidence="ML-KEM-768 key establishment",
        provenance=[EvidenceSource.AST],
        quantum_status=QuantumStatus.NOT_BROKEN_BY_KNOWN_QUANTUM_ATTACK,
    )
    cbom = build_cbom([finding], application_name="t")
    assert cbom["components"][0]["cryptoProperties"]["algorithmProperties"]["primitive"] == "kem"
    ok, errors = validate_cbom(cbom)
    assert ok, errors
