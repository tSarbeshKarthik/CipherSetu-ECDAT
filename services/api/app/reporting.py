from __future__ import annotations

from .models import ScanResponse


def markdown_report(scan: ScanResponse) -> str:
    risk_by_id = {r.finding_id: r for r in scan.risk}
    lines = [
        "# CipherSetu ECDAT Scan Report",
        "",
        f"**Scan ID:** `{scan.scan_id}`",
        "",
        "## Executive Summary",
        "",
        f"- Total findings: **{scan.summary.findings}**",
        f"- Quantum-vulnerable findings: **{scan.summary.vulnerable_findings}**",
        f"- Source findings: {scan.summary.source_findings}",
        f"- Dependency findings: {scan.summary.dependency_findings}",
        f"- Binary findings: {scan.summary.binary_findings}",
        f"- Container findings: {scan.summary.container_findings}",
        f"- Key/certificate findings: {scan.summary.certificate_findings}",
        "",
        "## Prioritised Findings",
        "",
        "`Quantum Priority` reflects **post-quantum migration urgency only**. Business impact is",
        "reported on its own axis and never converts a quantum-safe primitive into an urgent",
        "migration target. Classical status tracks present-day (non-quantum) weakness separately.",
        "",
        "| Quantum Priority | Q-Score | Primitive | Function | Evidence Location | Quantum Status | Classical Status | Business Impact | HNDL | Evidence |",
        "|---|---:|---|---|---|---|---|---|---|---|",
    ]
    ordered = sorted(
        scan.findings,
        key=lambda f: -(risk_by_id[f.finding_id].quantum_migration_score if f.finding_id in risk_by_id else 0),
    )
    for f in ordered:
        r = risk_by_id.get(f.finding_id)
        location = f"{f.path}:{f.line}" if f.line else f.path
        if r is None:
            lines.append(f"| P3 | 0 | {f.primitive} | {f.function} | `{location}` | {f.quantum_status.value} | - | - | - | - |")
            continue
        lines.append(
            f"| {r.quantum_priority} | {r.quantum_migration_score} | {f.primitive} | {f.function} | "
            f"`{location}` | {f.quantum_status.value} | {r.classical_security_status.value} | "
            f"{r.business_impact_level} ({r.business_impact_score}) | {r.hndl_status.value} | "
            f"{r.evidence_actionability.value} |"
        )

    scenarios = next((r.mosca_scenarios for r in scan.risk if r.mosca_scenarios), [])
    if scenarios:
        lines += [
            "",
            "## Mosca Scenario Analysis",
            "",
            "Scenario analysis across candidate horizons. **No CRQC arrival date is predicted.**",
            f"Exposure window = data lifetime + migration time = **{scenarios[0].exposure_years:g} years**.",
            "",
            "| Horizon | Exposure Exceeds Horizon |",
            "|---|---|",
        ]
        for s in scenarios:
            lines.append(f"| {s.horizon_years:g}y | {'yes — at risk' if s.at_risk else 'no'} |")
    lines += ["", "## Migration Candidates", ""]
    for c in scan.recommendations:
        lines += [
            f"### {c.current_primitive} — {c.current_function}",
            f"- Candidate: **{c.candidate}**",
            f"- Transition: {c.transition_mode}",
            f"- Fit score: {c.fit_score}/100",
            f"- Overhead: {c.overhead_profile}",
            f"- Implementation effort: {c.implementation_effort}",
            "",
        ]
    return "\n".join(lines)
