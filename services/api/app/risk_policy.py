"""Externalized, versioned risk-policy configuration.

Every numeric weight that was previously a hard-coded constant in app/risk.py now
lives here as a named field with a documented meaning, under a versioned policy
object. The DEFAULT policy's values are IDENTICAL to the previous hard-coded
constants (verified by the full existing risk-model test suite continuing to pass
unchanged), so this is a pure externalization, not a behaviour change: business
context still cannot manufacture quantum urgency (see risk.py's two-branch model),
it can only tune the bounded weights on each branch.

An organisation can supply its own RiskPolicy (e.g. loaded from a JSON file or a
future admin API) with a different `version` string; every RiskResult records which
policy version produced it, so historical scan interpretation stays traceable even
if the policy changes later (HANDOFF.md's "whose risk appetite is this?" gap).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class RiskPolicy(BaseModel):
    version: str = "2026.09-default"
    description: str = "CipherSetu default risk appetite, calibrated for a general enterprise posture."

    # Business impact scoring (its own axis; see risk.py _business_impact).
    sensitivity_weights: dict[str, int] = Field(default_factory=lambda: {"low": 5, "moderate": 10, "high": 18, "critical": 25})
    criticality_weights: dict[str, int] = Field(default_factory=lambda: {"low": 5, "moderate": 10, "high": 18, "critical": 25})
    exposure_business_weight: int = 20
    compliance_business_weight: int = 10

    # Mosca scenario horizons always evaluated in addition to the caller's selection.
    mosca_horizons: tuple[float, ...] = (5, 10, 15, 20)

    # Quantum-migration priority bands (applied to quantum_migration_score only).
    priority_p0_threshold: int = 80
    priority_p1_threshold: int = 60
    priority_p2_threshold: int = 35

    # Non-vulnerable branch caps -- the correctness invariant: business context can
    # modulate urgency on a genuinely vulnerable finding, but a non-vulnerable finding
    # can never be pushed into P1/P0 regardless of these caps' values, because the caps
    # themselves are enforced below the P1 threshold in risk.py's branch logic.
    partially_affected_score: int = 12
    partially_affected_score_cap: int = 34
    partially_affected_classical_penalty: int = 10
    unknown_status_score: int = 15
    unknown_status_score_cap: int = 25

    # Vulnerable branch modulation weights.
    vulnerable_base_score: int = 50
    mosca_at_risk_weight: int = 15
    hndl_applicable_weight: int = 10
    hndl_unresolved_weight: int = 3
    exposure_quantum_weight: int = 8
    compliance_quantum_weight: int = 4
    business_modulation_factor: float = 0.12
    confidence_penalty_investigation_required: int = -18
    confidence_penalty_verify_recommended: int = -6

    # Evidence-confidence bands (see risk.py _evidence_actionability).
    confidence_confirmed_threshold: float = 0.9
    confidence_verify_recommended_threshold: float = 0.7


DEFAULT_POLICY = RiskPolicy()


def load_policy(path: str | Path | None) -> RiskPolicy:
    """Load a RiskPolicy from a JSON file, falling back to DEFAULT_POLICY if unset."""
    if not path:
        return DEFAULT_POLICY
    p = Path(path)
    if not p.exists():
        return DEFAULT_POLICY
    data: dict[str, Any] = json.loads(p.read_text())
    return RiskPolicy(**data)
