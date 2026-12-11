"""SARIF 2.1.0 export for source-level cryptographic findings.

Only source-type findings carry a file/line locatable in a repository checkout, so
SARIF export (which is inherently location-based, for GitHub/GitLab/IDE code-scanning
integration) covers those; dependency/binary/certificate/container findings are
exported through the other machine-readable formats (CBOM, JSON findings) instead.
"""
from __future__ import annotations

from typing import Any

from .models import CryptoFinding, QuantumStatus, RiskResult

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"

_LEVEL_BY_QUANTUM_STATUS = {
    QuantumStatus.VULNERABLE: "error",
    QuantumStatus.PARTIALLY_AFFECTED: "warning",
    QuantumStatus.UNKNOWN: "note",
    QuantumStatus.NOT_BROKEN_BY_KNOWN_QUANTUM_ATTACK: "note",
}


def _rule_id(finding: CryptoFinding) -> str:
    return f"ciphersetu/{finding.primitive.lower().replace(' ', '-')}"


def _rule_definition(finding: CryptoFinding) -> dict[str, Any]:
    return {
        "id": _rule_id(finding),
        "name": f"{finding.primitive}Usage",
        "shortDescription": {"text": f"Use of cryptographic primitive {finding.primitive}"},
        "fullDescription": {
            "text": f"CipherSetu detected a call site or import referencing the {finding.primitive} "
                    "cryptographic primitive. See the result message for function/role, evidence and "
                    "quantum-migration recommendation."
        },
        "properties": {"tags": ["security", "cryptography", "post-quantum"]},
    }


def build_sarif(
    findings: list[CryptoFinding],
    risks: dict[str, RiskResult] | None = None,
    recommendations: dict[str, Any] | None = None,
    tool_version: str = "1.0.0-dev",
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log for source-type findings.

    `risks` and `recommendations` are optional finding_id-keyed lookups used to enrich
    the message/severity; when absent, findings are still exported with a level derived
    from quantum_status alone.
    """
    risks = risks or {}
    source_findings = [f for f in findings if f.source_type == "source" and f.line is not None]

    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in source_findings:
        rule = _rule_definition(f)
        rules.setdefault(rule["id"], rule)

        risk = risks.get(f.finding_id)
        level = _LEVEL_BY_QUANTUM_STATUS.get(f.quantum_status, "note")
        message_parts = [
            f"{f.primitive} ({f.function}) detected with confidence {f.confidence:.2f}.",
            f"Quantum status: {f.quantum_status.value}.",
        ]
        if risk is not None:
            message_parts.append(f"Quantum migration priority: {risk.quantum_priority} (score {risk.quantum_migration_score}).")
            message_parts.append(f"Recommended action: {risk.recommended_action}")
        else:
            message_parts.append("Investigate and correlate before drawing a migration conclusion.")

        results.append({
            "ruleId": rule["id"],
            "level": level,
            "message": {"text": " ".join(message_parts)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.path},
                    "region": {"startLine": max(1, f.line or 1)},
                }
            }],
            "properties": {
                "ciphersetu:finding_id": f.finding_id,
                "ciphersetu:primitive": f.primitive,
                "ciphersetu:function": f.function,
                "ciphersetu:confidence": f.confidence,
                "ciphersetu:quantum_status": f.quantum_status.value,
                "ciphersetu:evidence": f.evidence,
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CipherSetu",
                    "version": tool_version,
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }
