from __future__ import annotations

from collections import Counter
from pathlib import Path

from .binary import scan_binaries
from .cbom import build_cbom
from .certificates import scan_certificates
from .container_scan import scan_container_archives
from .dependency import scan_dependencies
from .graph import build_graph
from .models import BusinessContext, CryptoFinding, QuantumStatus, ScanResponse, ScanSummary
from .recommendations import recommend
from .risk import score_findings
from .scanner import scan_source_tree


def scan_tree(root: Path, application_name: str, business_context: BusinessContext | None = None,
              quantum_horizon_years: float = 10, deterministic_cbom: bool = False) -> ScanResponse:
    source_findings, considered, scanned = scan_source_tree(root)
    dep_findings = scan_dependencies(root)
    bin_findings = scan_binaries(root)
    container_findings = scan_container_archives(root)
    cert_findings = scan_certificates(root)

    findings: list[CryptoFinding] = []
    seen: set[str] = set()
    for f in source_findings + dep_findings + bin_findings + container_findings + cert_findings:
        if f.finding_id in seen:
            continue
        seen.add(f.finding_id)
        findings.append(f)
    findings.sort(key=lambda f: (f.path, f.line or 0, f.source_type, f.primitive))

    vulnerable = sum(1 for f in findings if f.quantum_status == QuantumStatus.VULNERABLE)
    counts = Counter(f.source_type for f in findings)
    cbom = build_cbom(findings, application_name=application_name, deterministic=deterministic_cbom)
    graph = build_graph(findings, application_name)
    ctx = business_context or BusinessContext()
    risks = score_findings(findings, ctx, quantum_horizon_years=quantum_horizon_years)
    recommendations = recommend(findings)

    return ScanResponse(
        scan_id="pending",
        summary=ScanSummary(
            files_considered=considered,
            files_scanned=scanned,
            findings=len(findings),
            vulnerable_findings=vulnerable,
            ignored_files=max(0, considered - scanned),
            source_findings=counts["source"],
            dependency_findings=counts["dependency"],
            binary_findings=counts["binary"],
            container_findings=counts["container"],
            certificate_findings=counts["certificate"],
        ),
        findings=findings,
        cbom=cbom,
        graph=graph,
        risk=risks,
        recommendations=recommendations,
    )
