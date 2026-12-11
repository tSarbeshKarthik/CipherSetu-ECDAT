from __future__ import annotations

from app.models import BusinessContext, CryptoFinding, EvidenceSource, QuantumStatus
from app.risk import score_findings
from app.risk_policy import DEFAULT_POLICY, RiskPolicy


def _finding(quantum_status: QuantumStatus, primitive="AES", function="symmetric encryption", confidence=0.95) -> CryptoFinding:
    return CryptoFinding(
        finding_id=f"cf-policy-test-{primitive}-{function}",
        source_type="source",
        path="a.py",
        primitive=primitive,
        function=function,
        confidence=confidence,
        evidence="evidence",
        provenance=[EvidenceSource.AST],
        quantum_status=quantum_status,
    )


def test_default_policy_version_is_recorded_on_every_result():
    ctx = BusinessContext()
    results = score_findings([_finding(QuantumStatus.VULNERABLE, primitive="RSA", function="signature")], ctx)
    assert results[0].policy_version == DEFAULT_POLICY.version


def test_custom_policy_can_tune_bounded_weights_without_breaking_invariant():
    """A stricter organisation can raise vulnerable-branch weights and lower priority
    thresholds -- but a non-vulnerable finding must STILL never reach P0/P1, because
    that invariant is enforced by the branch structure in risk.py, not by the specific
    constant values a policy supplies."""
    strict = RiskPolicy(
        version="2026.09-strict-org",
        priority_p0_threshold=50,
        priority_p1_threshold=30,
        exposure_quantum_weight=20,
        compliance_quantum_weight=15,
    )
    ctx = BusinessContext(internet_exposed=True, compliance_required=True, business_criticality="critical", data_sensitivity="critical")

    vulnerable = score_findings([_finding(QuantumStatus.VULNERABLE, primitive="RSA", function="encryption")], ctx, policy=strict)[0]
    assert vulnerable.quantum_priority == "P0"
    assert vulnerable.policy_version == "2026.09-strict-org"

    non_vulnerable = score_findings(
        [_finding(QuantumStatus.NOT_BROKEN_BY_KNOWN_QUANTUM_ATTACK, primitive="AES", function="symmetric encryption")],
        ctx, policy=strict,
    )[0]
    assert non_vulnerable.quantum_priority in ("P2", "P3")
    assert non_vulnerable.quantum_migration_score < strict.priority_p1_threshold


def test_custom_policy_changes_business_impact_weighting_only():
    lenient = RiskPolicy(version="2026.09-lenient", exposure_business_weight=0, compliance_business_weight=0)
    ctx = BusinessContext(internet_exposed=True, compliance_required=True)
    default_result = score_findings([_finding(QuantumStatus.VULNERABLE)], ctx, policy=DEFAULT_POLICY)[0]
    lenient_result = score_findings([_finding(QuantumStatus.VULNERABLE)], ctx, policy=lenient)[0]
    assert lenient_result.business_impact_score < default_result.business_impact_score
