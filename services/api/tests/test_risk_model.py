"""Regression tests for the separated quantum-risk / business-impact / classical-status model.

The central invariant under test: business criticality raises CONSEQUENCE, it must never
manufacture quantum vulnerability or urgent PQC migration urgency where none exists.
"""
from __future__ import annotations

import pytest

from app.models import (
    BusinessContext,
    ClassicalSecurityStatus,
    CryptoFinding,
    EvidenceActionability,
    EvidenceSource,
    HndlStatus,
    QuantumStatus,
)
from app.recommendations import recommend
from app.risk import score_findings

CRITICAL_CTX = BusinessContext(
    data_sensitivity="critical",
    data_lifetime_years=15,
    business_criticality="critical",
    migration_time_years=3,
    internet_exposed=True,
    compliance_required=True,
)


def _finding(primitive: str, function: str, status: QuantumStatus,
             confidence: float = 0.97, source_type: str = "source") -> CryptoFinding:
    return CryptoFinding(
        finding_id=f"{primitive}-{function}-{confidence}".replace(" ", "_"),
        source_type=source_type,
        path="a.src",
        line=1,
        primitive=primitive,
        function=function,
        confidence=confidence,
        evidence=f"{primitive} {function}",
        provenance=[EvidenceSource.AST],
        quantum_status=status,
    )


def _score(finding: CryptoFinding, ctx: BusinessContext = CRITICAL_CTX, horizon: float = 10):
    return score_findings([finding], ctx, quantum_horizon_years=horizon)[0]


# --- A: AES in a critical business context ---------------------------------------

def test_a_aes_in_critical_context_is_not_urgent_pqc_migration():
    r = _score(_finding("AES", "symmetric encryption", QuantumStatus.PARTIALLY_AFFECTED))
    assert r.quantum_vulnerable is False
    assert r.quantum_priority in {"P2", "P3"}
    assert r.quantum_priority not in {"P0", "P1"}
    # Business impact is still reported loudly on its own axis.
    assert r.business_impact_level == "critical"
    assert r.business_impact_score >= 75
    assert r.classical_security_status == ClassicalSecurityStatus.ACCEPTABLE
    assert "does not raise quantum migration urgency" in " ".join(r.rationale)


# --- B: SHA-256 in a critical system ---------------------------------------------

def test_b_sha256_in_critical_context_is_not_p0_or_p1():
    r = _score(_finding("SHA-256", "hash", QuantumStatus.PARTIALLY_AFFECTED))
    assert r.quantum_priority not in {"P0", "P1"}
    assert r.quantum_vulnerable is False
    assert r.business_impact_level == "critical"
    assert r.hndl_status == HndlStatus.NOT_APPLICABLE


# --- C: unresolved CRYPTO-LIBRARY finding ----------------------------------------

def test_c_unresolved_crypto_library_requires_investigation_not_migration():
    r = _score(_finding("CRYPTO-LIBRARY", "dependency", QuantumStatus.UNKNOWN,
                        confidence=0.8, source_type="dependency"))
    assert r.quantum_priority not in {"P0", "P1"}
    assert "investigate" in r.recommended_action.lower()
    assert "correlate" in r.recommended_action.lower()
    assert r.classical_security_status == ClassicalSecurityStatus.UNKNOWN


# --- D: RSA encryption -------------------------------------------------------------

def test_d_rsa_encryption_is_vulnerable_hndl_relevant_with_mosca_scenarios():
    r = _score(_finding("RSA", "encryption", QuantumStatus.VULNERABLE))
    assert r.quantum_vulnerable is True
    assert r.quantum_priority in {"P0", "P1"}
    assert r.hndl_status == HndlStatus.APPLICABLE
    assert r.harvest_now_decrypt_later is True
    assert r.mosca_at_risk is True
    assert {s.horizon_years for s in r.mosca_scenarios} >= {5, 10, 15, 20}


# --- E: RSA signing ----------------------------------------------------------------

def test_e_rsa_signing_is_migration_relevant_but_not_hndl():
    r = _score(_finding("RSA", "signing", QuantumStatus.VULNERABLE))
    assert r.quantum_vulnerable is True
    assert r.quantum_migration_score >= 60
    assert r.hndl_status == HndlStatus.NOT_APPLICABLE
    assert r.harvest_now_decrypt_later is False
    assert "forgery" in r.hndl_rationale.lower()


# --- F: RSA signature verification -------------------------------------------------

def test_f_rsa_signature_verification_is_not_hndl():
    r = _score(_finding("RSA", "signature verification", QuantumStatus.VULNERABLE))
    assert r.harvest_now_decrypt_later is False
    assert r.hndl_status == HndlStatus.NOT_APPLICABLE


# --- G: RSA key generation with unknown use ----------------------------------------

def test_g_rsa_key_generation_unresolved_role_no_hndl_and_abstains():
    f = _finding("RSA", "key generation", QuantumStatus.VULNERABLE)
    r = _score(f)
    assert r.quantum_vulnerable is True
    assert r.hndl_status == HndlStatus.UNRESOLVED
    assert r.harvest_now_decrypt_later is False

    # Recommendation correctness must not regress.
    rec = next(c for c in recommend([f]) if c.current_primitive == "RSA")
    assert rec.status == "abstain"
    assert "ABSTAIN" in rec.candidate


# --- H: certificate-derived RSA public key with unresolved role --------------------

def test_h_certificate_rsa_public_key_no_blind_hndl_no_blind_ml_kem():
    f = _finding("RSA", "certificate / public-key", QuantumStatus.VULNERABLE,
                 source_type="certificate")
    r = _score(f)
    assert r.harvest_now_decrypt_later is False
    rec = next(c for c in recommend([f]) if c.current_primitive == "RSA")
    assert rec.status == "abstain"
    assert "ML-KEM" not in rec.candidate


def test_h2_combined_public_key_slash_signature_label_is_not_hndl():
    # The legacy combined label is not a resolved confidentiality use. This was the
    # specific pre-existing defect: it previously returned HNDL=True.
    r = _score(_finding("RSA", "public-key / signature", QuantumStatus.VULNERABLE))
    assert r.harvest_now_decrypt_later is False
    assert r.hndl_status == HndlStatus.UNRESOLVED


# --- I: low-confidence vulnerable finding ------------------------------------------

def test_i_low_confidence_vulnerable_retains_severity_but_needs_confirmation():
    high = _score(_finding("RSA", "encryption", QuantumStatus.VULNERABLE, confidence=0.98))
    low = _score(_finding("RSA", "encryption", QuantumStatus.VULNERABLE, confidence=0.55))

    # Severity is not hidden: still flagged vulnerable and still HNDL-relevant.
    assert low.quantum_vulnerable is True
    assert low.hndl_status == HndlStatus.APPLICABLE
    # But it is not an execution-grade migration order.
    assert low.evidence_actionability == EvidenceActionability.INVESTIGATION_REQUIRED
    assert low.quantum_migration_score < high.quantum_migration_score
    assert "if confirmed" in low.recommended_action.lower()
    assert high.evidence_actionability == EvidenceActionability.CONFIRMED


# --- J: classical weakness separate from quantum urgency ---------------------------

@pytest.mark.parametrize("primitive,expected", [
    ("MD5", ClassicalSecurityStatus.BROKEN),
    ("DES", ClassicalSecurityStatus.BROKEN),
    ("SHA-1", ClassicalSecurityStatus.DEPRECATED),
    ("3DES", ClassicalSecurityStatus.DEPRECATED),
])
def test_j_classical_weakness_tracked_separately_from_quantum_migration(primitive, expected):
    function = "hash" if primitive in {"MD5", "SHA-1"} else "symmetric encryption"
    r = _score(_finding(primitive, function, QuantumStatus.PARTIALLY_AFFECTED))
    assert r.classical_security_status == expected
    # Classically broken/deprecated, but NOT an urgent post-quantum migration target.
    assert r.quantum_vulnerable is False
    assert r.quantum_priority not in {"P0", "P1"}
    assert "classical" in r.recommended_action.lower()


def test_j2_modern_pqc_primitive_is_quantum_safe_and_zero_urgency():
    r = _score(_finding("ML-KEM", "key agreement",
                        QuantumStatus.NOT_BROKEN_BY_KNOWN_QUANTUM_ATTACK))
    assert r.classical_security_status == ClassicalSecurityStatus.QUANTUM_SAFE_STANDARD
    assert r.quantum_migration_score == 0
    assert r.quantum_priority == "P3"
    assert r.harvest_now_decrypt_later is False


# --- K: multiple Mosca horizons ----------------------------------------------------

def test_k_mosca_scenarios_are_deterministic_across_horizons():
    # Documented worked example: lifetime 8 + migration 3 = 11 years of exposure.
    ctx = BusinessContext(
        data_sensitivity="high", data_lifetime_years=8,
        business_criticality="high", migration_time_years=3,
    )
    r = score_findings(
        [_finding("RSA", "encryption", QuantumStatus.VULNERABLE)], ctx, quantum_horizon_years=10
    )[0]
    by_horizon = {s.horizon_years: s for s in r.mosca_scenarios}

    assert by_horizon[5].at_risk is True    # 11 > 5
    assert by_horizon[10].at_risk is True   # 11 > 10
    assert by_horizon[15].at_risk is False  # 11 < 15
    assert by_horizon[20].at_risk is False  # 11 < 20
    assert all(s.exposure_years == 11 for s in r.mosca_scenarios)
    # The selected horizon drives the scalar flag.
    assert r.mosca_at_risk is True


def test_k2_selected_horizon_is_always_present_in_scenarios():
    ctx = BusinessContext(data_lifetime_years=5, migration_time_years=2)
    r = score_findings(
        [_finding("RSA", "encryption", QuantumStatus.VULNERABLE)], ctx, quantum_horizon_years=7
    )[0]
    assert 7 in {s.horizon_years for s in r.mosca_scenarios}
    # exposure 7 is not > 7, so the boundary is strict.
    assert r.mosca_at_risk is False


def test_k3_non_vulnerable_finding_never_flags_mosca_at_risk():
    r = _score(_finding("AES", "symmetric encryption", QuantumStatus.PARTIALLY_AFFECTED))
    assert r.mosca_at_risk is False
    # Scenario table is still exposed for transparency.
    assert r.mosca_scenarios


# --- backward compatibility --------------------------------------------------------

def test_legacy_score_and_priority_mirror_quantum_migration_fields():
    r = _score(_finding("RSA", "encryption", QuantumStatus.VULNERABLE))
    assert r.score == r.quantum_migration_score
    assert r.priority == r.quantum_priority
