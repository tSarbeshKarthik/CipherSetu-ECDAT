from __future__ import annotations

from collections import Counter
from typing import Any

from .models import ClassicalSecurityStatus, CryptoFinding, EvidenceActionability, QuantumStatus, RiskResult


def _component_key(component: dict[str, Any]) -> str:
    return "|".join([
        str(component.get("type", "")),
        str(component.get("name", "")),
        str(component.get("version", "")),
        str(component.get("bom-ref", "")),
    ])


def diff_cbom(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    b = {_component_key(c): c for c in before.get("components", [])}
    a = {_component_key(c): c for c in after.get("components", [])}
    added = [a[k] for k in sorted(a.keys() - b.keys())]
    removed = [b[k] for k in sorted(b.keys() - a.keys())]
    unchanged = len(a.keys() & b.keys())
    return {
        "added": added,
        "removed": removed,
        "unchanged_count": unchanged,
        "summary": {"added": len(added), "removed": len(removed), "unchanged": unchanged},
    }


def evaluate_policy(
    findings: list[CryptoFinding],
    fail_on_new_quantum_vulnerable: bool = True,
    min_confidence: float = 0.80,
    risk_results: list[RiskResult] | None = None,
    cbom_valid: bool | None = None,
    fail_on_classically_broken: bool = True,
    fail_on_invalid_cbom: bool = True,
) -> dict[str, Any]:
    """Deterministic CI policy gate.

    Configurable failure conditions (all default to the conservative "fail" side):
    - confirmed new P0 quantum-vulnerable use (fail_on_new_quantum_vulnerable)
    - a classically broken/deprecated primitive in use (fail_on_classically_broken;
      requires risk_results, since classical status is a risk-engine output)
    - an invalid CBOM (fail_on_invalid_cbom; requires cbom_valid to have been computed
      by the caller via app.cbom_validate.validate_cbom)

    High-severity unresolved evidence is reported (not currently a hard failure by
    default) as `needs_investigation`, since abstaining on unresolved evidence is a
    correctness requirement (see risk.py) -- CI should surface it, not silently pass.
    """
    violations: list[dict[str, Any]] = []
    needs_investigation: list[dict[str, Any]] = []
    risk_by_id = {r.finding_id: r for r in (risk_results or [])}

    for f in findings:
        risk = risk_by_id.get(f.finding_id)

        if f.confidence < min_confidence:
            if risk and risk.evidence_actionability == EvidenceActionability.INVESTIGATION_REQUIRED and risk.quantum_priority in ("P0", "P1"):
                needs_investigation.append({
                    "finding_id": f.finding_id, "path": f.path, "line": f.line,
                    "primitive": f.primitive, "reason": "high migration-urgency score but low-confidence/unresolved evidence",
                })
            continue

        if fail_on_new_quantum_vulnerable and f.quantum_status == QuantumStatus.VULNERABLE:
            violations.append({
                "finding_id": f.finding_id,
                "path": f.path,
                "line": f.line,
                "primitive": f.primitive,
                "function": f.function,
                "reason": "quantum-vulnerable cryptography above confidence threshold",
                "category": "quantum-vulnerable",
            })

        if fail_on_classically_broken and risk is not None and risk.classical_security_status in (
            ClassicalSecurityStatus.BROKEN, ClassicalSecurityStatus.DEPRECATED,
        ):
            violations.append({
                "finding_id": f.finding_id,
                "path": f.path,
                "line": f.line,
                "primitive": f.primitive,
                "function": f.function,
                "reason": f"classically {risk.classical_security_status.value} primitive in use",
                "category": "classical-security",
            })

    if fail_on_invalid_cbom and cbom_valid is False:
        violations.append({
            "finding_id": None, "path": None, "line": None, "primitive": None,
            "reason": "generated CBOM failed CycloneDX 1.6 schema validation",
            "category": "cbom-invalid",
        })

    return {
        "status": "fail" if violations else "pass",
        "violations": violations,
        "needs_investigation": needs_investigation,
        "policy": {
            "fail_on_new_quantum_vulnerable": fail_on_new_quantum_vulnerable,
            "min_confidence": min_confidence,
            "fail_on_classically_broken": fail_on_classically_broken,
            "fail_on_invalid_cbom": fail_on_invalid_cbom,
        },
    }
