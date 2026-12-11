from __future__ import annotations

from .models import (
    BusinessContext,
    ClassicalSecurityStatus,
    CryptoFinding,
    EvidenceActionability,
    HndlStatus,
    MoscaScenario,
    QuantumStatus,
    RiskResult,
)
from .risk_policy import DEFAULT_POLICY, RiskPolicy

# Backward-compatible module-level aliases (mirror DEFAULT_POLICY exactly). Prefer
# passing an explicit RiskPolicy to score_findings for anything version-sensitive;
# these remain for existing imports/tests that reference the old constant names.
SENSITIVITY = DEFAULT_POLICY.sensitivity_weights
CRITICALITY = DEFAULT_POLICY.criticality_weights

# Scenario horizons always evaluated, in addition to the caller's selected horizon.
# These are scenario analysis points, NOT predictions of CRQC arrival.
DEFAULT_MOSCA_HORIZONS: tuple[float, ...] = DEFAULT_POLICY.mosca_horizons

# Priority bands. Applied to the QUANTUM MIGRATION score only.
_P0, _P1, _P2 = DEFAULT_POLICY.priority_p0_threshold, DEFAULT_POLICY.priority_p1_threshold, DEFAULT_POLICY.priority_p2_threshold

# A finding that is not quantum-vulnerable can never be driven into an urgent PQC
# migration band by business context. This cap is the core correctness fix: business
# importance raises consequence, it does not manufacture quantum vulnerability.
NON_VULNERABLE_QUANTUM_SCORE_CAP = _P2 - 1  # => at most P3... see _cap_for_status
PARTIALLY_AFFECTED_SCORE_CAP = DEFAULT_POLICY.partially_affected_score_cap  # => P3/P2 boundary, never P1/P0
UNKNOWN_STATUS_SCORE_CAP = DEFAULT_POLICY.unknown_status_score_cap          # => P3, "needs investigation"

# ---------------------------------------------------------------------------
# Cryptographic-function semantics for HNDL.
#
# HNDL only makes sense where FUTURE DECRYPTION of harvested confidential material is
# meaningful. Signing/verification/hashing/MAC produce no confidential plaintext to
# harvest; key generation and bare certificate metadata do not establish how the key is
# actually used.
# ---------------------------------------------------------------------------
CONFIDENTIALITY_FUNCTIONS = {
    "encryption",
    "decryption",
    "public-key encryption",
    "symmetric encryption",
    "key agreement",
    "key establishment",
    "key encapsulation",
}
NON_CONFIDENTIALITY_FUNCTIONS = {
    "signing",
    "signature verification",
    "signature",
    "hash",
    "message authentication",
    "certificate / public-key",
}
# Roles that do not, on their own, establish whether confidentiality is involved.
# NOTE: "public-key / signature" is a *combined* legacy label, not a resolved
# confidentiality use, so it must land here rather than in CONFIDENTIALITY_FUNCTIONS.
UNRESOLVED_ROLE_FUNCTIONS = {
    "unknown / unresolved",
    "unknown",
    "key generation",
    "public-key / signature",
    "private key material",
    "public key material",
    "encrypted private key material",
    "key / certificate",
    "dependency",
    "container dependency",
}

# ---------------------------------------------------------------------------
# Classical (non-quantum) status per primitive.
# ---------------------------------------------------------------------------
CLASSICAL_STATUS: dict[str, ClassicalSecurityStatus] = {
    "MD5": ClassicalSecurityStatus.BROKEN,
    "DES": ClassicalSecurityStatus.BROKEN,
    "SHA-1": ClassicalSecurityStatus.DEPRECATED,
    "3DES": ClassicalSecurityStatus.DEPRECATED,
    "RC4": ClassicalSecurityStatus.BROKEN,
    "AES": ClassicalSecurityStatus.ACCEPTABLE,
    "CHACHA20": ClassicalSecurityStatus.ACCEPTABLE,
    "XSALSA20": ClassicalSecurityStatus.ACCEPTABLE,
    "SHA-256": ClassicalSecurityStatus.ACCEPTABLE,
    "SHA-384": ClassicalSecurityStatus.ACCEPTABLE,
    "SHA-512": ClassicalSecurityStatus.ACCEPTABLE,
    "BLAKE2B": ClassicalSecurityStatus.ACCEPTABLE,
    "HMAC": ClassicalSecurityStatus.ACCEPTABLE,
    "RSA": ClassicalSecurityStatus.ACCEPTABLE,
    "ECDSA": ClassicalSecurityStatus.ACCEPTABLE,
    "ECDH": ClassicalSecurityStatus.ACCEPTABLE,
    "DH": ClassicalSecurityStatus.ACCEPTABLE,
    "DSA": ClassicalSecurityStatus.DEPRECATED,
    "ED25519": ClassicalSecurityStatus.ACCEPTABLE,
    "ED448": ClassicalSecurityStatus.ACCEPTABLE,
    "X25519": ClassicalSecurityStatus.ACCEPTABLE,
    "X448": ClassicalSecurityStatus.ACCEPTABLE,
    "ML-KEM": ClassicalSecurityStatus.QUANTUM_SAFE_STANDARD,
    "ML-DSA": ClassicalSecurityStatus.QUANTUM_SAFE_STANDARD,
    "SLH-DSA": ClassicalSecurityStatus.QUANTUM_SAFE_STANDARD,
}

_CLASSICAL_NOTE = {
    ClassicalSecurityStatus.BROKEN: "Primitive is broken against classical attacks and should be replaced regardless of quantum timelines.",
    ClassicalSecurityStatus.DEPRECATED: "Primitive is deprecated/weak under classical analysis and should be phased out independently of quantum risk.",
    ClassicalSecurityStatus.ACCEPTABLE: "Primitive is classically acceptable subject to correct key size, mode and implementation.",
    ClassicalSecurityStatus.QUANTUM_SAFE_STANDARD: "Primitive is a current NIST post-quantum standard.",
    ClassicalSecurityStatus.UNKNOWN: "Classical security status could not be determined from available evidence.",
}


def _classical_status(finding: CryptoFinding) -> ClassicalSecurityStatus:
    return CLASSICAL_STATUS.get(finding.primitive.upper(), ClassicalSecurityStatus.UNKNOWN)


def _business_impact(context: BusinessContext, policy: RiskPolicy) -> tuple[int, str, list[str]]:
    """Business impact is scored on its OWN axis. It never enters the quantum
    vulnerability determination."""
    rationale: list[str] = []
    score = policy.sensitivity_weights[context.data_sensitivity] + policy.criticality_weights[context.business_criticality]
    rationale.append(
        f"Business impact inputs: data sensitivity={context.data_sensitivity}, "
        f"business criticality={context.business_criticality} (supplied as explicit business context, "
        f"not inferred from code)."
    )
    if context.internet_exposed:
        score += policy.exposure_business_weight
        rationale.append("Asset is externally exposed, increasing business consequence.")
    if context.compliance_required:
        score += policy.compliance_business_weight
        rationale.append("Compliance obligations increase business consequence.")
    score = min(score, 100)
    level = "critical" if score >= 75 else "high" if score >= 55 else "moderate" if score >= 30 else "low"
    return score, level, rationale


def _evidence_actionability(confidence: float, policy: RiskPolicy) -> EvidenceActionability:
    if confidence >= policy.confidence_confirmed_threshold:
        return EvidenceActionability.CONFIRMED
    if confidence >= policy.confidence_verify_recommended_threshold:
        return EvidenceActionability.VERIFY_RECOMMENDED
    return EvidenceActionability.INVESTIGATION_REQUIRED


def _hndl(finding: CryptoFinding, context: BusinessContext, quantum_horizon_years: float,
          vulnerable: bool) -> tuple[HndlStatus, str]:
    function = (finding.function or "unknown").lower()

    if not vulnerable:
        return (
            HndlStatus.NOT_APPLICABLE,
            "Primitive is not broken by known quantum attacks, so harvested ciphertext is not "
            "expected to become retrospectively decryptable on the strength of quantum advances alone.",
        )
    if function in NON_CONFIDENTIALITY_FUNCTIONS:
        return (
            HndlStatus.NOT_APPLICABLE,
            f"Cryptographic function is '{finding.function}', which does not protect confidential "
            "plaintext. Harvesting the traffic yields nothing that future decryption could reveal; "
            "the quantum concern here is forgery/impersonation, not retrospective disclosure.",
        )
    if function in UNRESOLVED_ROLE_FUNCTIONS or function not in CONFIDENTIALITY_FUNCTIONS:
        return (
            HndlStatus.UNRESOLVED,
            f"Cryptographic function is '{finding.function}', which does not establish whether this "
            "key protects confidentiality. HNDL exposure is neither proven nor ruled out; correlate "
            "the key's actual operational use before treating it as a harvest target.",
        )

    long_lived = context.data_lifetime_years >= max(3, quantum_horizon_years - 2)
    if not long_lived:
        return (
            HndlStatus.NOT_APPLICABLE,
            f"Confidentiality use is confirmed, but the stated data lifetime "
            f"({context.data_lifetime_years}y) is short relative to the selected {quantum_horizon_years}y "
            "horizon, so harvested data would lose value before retrospective decryption is plausible.",
        )
    return (
        HndlStatus.APPLICABLE,
        f"Confidentiality-protecting use ('{finding.function}') of a quantum-vulnerable primitive with a "
        f"stated data lifetime of {context.data_lifetime_years}y. Ciphertext captured today could be "
        "retained and decrypted once a cryptographically relevant quantum computer exists.",
    )


def _mosca_scenarios(context: BusinessContext, horizons: tuple[float, ...]) -> list[MoscaScenario]:
    exposure = context.data_lifetime_years + context.migration_time_years
    return [
        MoscaScenario(horizon_years=h, exposure_years=exposure, at_risk=exposure > h)
        for h in sorted(set(horizons))
    ]


def _priority(score: int, policy: RiskPolicy) -> str:
    return (
        "P0" if score >= policy.priority_p0_threshold
        else "P1" if score >= policy.priority_p1_threshold
        else "P2" if score >= policy.priority_p2_threshold
        else "P3"
    )


def _quantum_migration_score(
    finding: CryptoFinding,
    context: BusinessContext,
    quantum_horizon_years: float,
    business_score: int,
    hndl_status: HndlStatus,
    mosca_at_risk: bool,
    actionability: EvidenceActionability,
    classical: ClassicalSecurityStatus,
    policy: RiskPolicy,
) -> tuple[int, bool, list[str]]:
    rationale: list[str] = []
    status = finding.quantum_status
    vulnerable = status == QuantumStatus.VULNERABLE

    if not vulnerable:
        # --- Non-vulnerable branch -------------------------------------------------
        # Business context is deliberately NOT added here. A critical system using AES
        # or SHA-256 is operationally important, but that does not make it an urgent
        # post-quantum migration target.
        if status == QuantumStatus.PARTIALLY_AFFECTED:
            score = policy.partially_affected_score
            rationale.append(
                "Primitive is not broken by known quantum attacks; quantum search reduces its generic "
                "security margin only. This is a key-size/parameter review item, not a PQC replacement item."
            )
            if classical in {ClassicalSecurityStatus.BROKEN, ClassicalSecurityStatus.DEPRECATED}:
                score += policy.partially_affected_classical_penalty
                rationale.append(
                    f"{_CLASSICAL_NOTE[classical]} This raises remediation urgency on the CLASSICAL axis; "
                    "see classical_security_status. It is tracked separately from quantum migration urgency."
                )
            score = min(score, policy.partially_affected_score_cap)
        elif status == QuantumStatus.NOT_BROKEN_BY_KNOWN_QUANTUM_ATTACK:
            score = 0
            rationale.append("Primitive is a current post-quantum standard; no quantum migration required.")
        else:  # UNKNOWN
            score = min(policy.unknown_status_score, policy.unknown_status_score_cap)
            rationale.append(
                "Quantum status is unresolved from available evidence. This finding requires investigation "
                "and correlation to a concrete primitive/function before any migration decision; it is not "
                "an immediate PQC migration item."
            )
        rationale.append(
            f"Business impact is scored separately (business_impact_score={business_score}) and does not "
            "raise quantum migration urgency for a primitive that is not quantum-vulnerable."
        )
        return score, vulnerable, rationale

    # --- Vulnerable branch -----------------------------------------------------
    score = policy.vulnerable_base_score
    rationale.append(
        "Primitive is vulnerable to known quantum attacks (Shor's algorithm), so its security collapses "
        "rather than degrades once a cryptographically relevant quantum computer exists."
    )

    if mosca_at_risk:
        score += policy.mosca_at_risk_weight
        rationale.append(
            f"Mosca condition holds at the selected {quantum_horizon_years}y horizon: data lifetime "
            f"({context.data_lifetime_years}y) + migration time ({context.migration_time_years}y) exceeds it. "
            "Scenario analysis only — no CRQC arrival date is claimed."
        )
    else:
        rationale.append(
            f"Mosca condition does not hold at the selected {quantum_horizon_years}y horizon; see "
            "mosca_scenarios for sensitivity across other horizons."
        )

    if hndl_status == HndlStatus.APPLICABLE:
        score += policy.hndl_applicable_weight
        rationale.append("Harvest-now-decrypt-later exposure applies to this confidentiality use.")
    elif hndl_status == HndlStatus.UNRESOLVED:
        score += policy.hndl_unresolved_weight
        rationale.append(
            "HNDL exposure is unresolved because the cryptographic role is not established; migration is "
            "still required for the vulnerable primitive, but confidentiality exposure is not proven."
        )

    if context.internet_exposed:
        score += policy.exposure_quantum_weight
        rationale.append("Externally exposed attack surface accelerates migration need.")
    if context.compliance_required:
        score += policy.compliance_quantum_weight
        rationale.append("Compliance obligations accelerate migration need.")

    # Business impact MODULATES urgency for a genuinely vulnerable use (bounded), but is
    # never the cause of it.
    modulation = round(business_score * policy.business_modulation_factor)
    if modulation:
        score += modulation
        rationale.append(
            f"Business impact ({business_score}/100) modulates migration urgency for this genuinely "
            f"vulnerable use by +{modulation}."
        )

    # Evidence confidence gates execution-grade action without hiding severity.
    if actionability == EvidenceActionability.INVESTIGATION_REQUIRED:
        score += policy.confidence_penalty_investigation_required
        rationale.append(
            f"Evidence confidence is low ({finding.confidence:.2f}). The primitive is potentially severe IF "
            "CONFIRMED, but this finding is not yet a confirmed migration order — verify the usage before "
            "executing remediation."
        )
    elif actionability == EvidenceActionability.VERIFY_RECOMMENDED:
        score += policy.confidence_penalty_verify_recommended
        rationale.append(
            f"Evidence confidence is moderate ({finding.confidence:.2f}); confirm the call site before "
            "committing migration effort."
        )

    return max(0, min(score, 100)), vulnerable, rationale


def score_findings(
    findings: list[CryptoFinding],
    context: BusinessContext,
    quantum_horizon_years: float = 10,
    mosca_horizons: tuple[float, ...] | None = None,
    policy: RiskPolicy = DEFAULT_POLICY,
) -> list[RiskResult]:
    results: list[RiskResult] = []
    business_score, business_level, business_rationale = _business_impact(context, policy)
    horizons = tuple(mosca_horizons if mosca_horizons is not None else policy.mosca_horizons) + (quantum_horizon_years,)
    scenarios = _mosca_scenarios(context, horizons)
    selected = next((s for s in scenarios if s.horizon_years == quantum_horizon_years), None)
    mosca_selected = bool(selected.at_risk) if selected else False

    for f in findings:
        classical = _classical_status(f)
        actionability = _evidence_actionability(f.confidence, policy)
        vulnerable = f.quantum_status == QuantumStatus.VULNERABLE
        hndl_status, hndl_rationale = _hndl(f, context, quantum_horizon_years, vulnerable)
        mosca_at_risk = bool(mosca_selected and vulnerable)

        score, vulnerable, rationale = _quantum_migration_score(
            f, context, quantum_horizon_years, business_score, hndl_status,
            mosca_at_risk, actionability, classical, policy,
        )
        rationale.append(_CLASSICAL_NOTE[classical])
        rationale.extend(business_rationale)
        rationale.append(hndl_rationale)

        priority = _priority(score, policy)

        if not vulnerable and f.quantum_status == QuantumStatus.UNKNOWN:
            action = ("Investigate and correlate this finding to a concrete primitive and cryptographic "
                      "function before making any migration decision.")
        elif not vulnerable and classical in {ClassicalSecurityStatus.BROKEN, ClassicalSecurityStatus.DEPRECATED}:
            action = ("Replace on classical-security grounds (broken/deprecated primitive). This is not a "
                      "post-quantum migration driver.")
        elif not vulnerable:
            action = ("No quantum-driven migration required. Retain in CBOM and review key sizes/modes as "
                      "part of normal cryptographic hygiene.")
        elif actionability == EvidenceActionability.INVESTIGATION_REQUIRED:
            action = ("Confirm this usage first: potentially severe if confirmed, but evidence is currently "
                      "heuristic-only and not execution-grade.")
        else:
            action = {
                "P0": "Plan immediate migration or hybrid transition; validate interoperability and rescan after remediation.",
                "P1": "Prioritise migration in the current roadmap and benchmark candidate PQC/hybrid options.",
                "P2": "Schedule migration and monitor standards/library support.",
                "P3": "Monitor and retain in CBOM; no immediate quantum-driven migration required.",
            }[priority]

        results.append(RiskResult(
            finding_id=f.finding_id,
            score=score,
            priority=priority,
            mosca_at_risk=mosca_at_risk,
            harvest_now_decrypt_later=(hndl_status == HndlStatus.APPLICABLE),
            rationale=rationale,
            recommended_action=action,
            quantum_vulnerable=vulnerable,
            quantum_migration_score=score,
            quantum_priority=priority,
            business_impact_score=business_score,
            business_impact_level=business_level,
            classical_security_status=classical,
            evidence_confidence=f.confidence,
            evidence_actionability=actionability,
            mosca_scenarios=scenarios,
            hndl_status=hndl_status,
            hndl_rationale=hndl_rationale,
            policy_version=policy.version,
        ))
    return sorted(results, key=lambda r: (-r.quantum_migration_score, r.finding_id))
