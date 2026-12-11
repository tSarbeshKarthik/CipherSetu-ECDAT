from __future__ import annotations

from pathlib import Path

from app.orchestrator import scan_tree
from app.sarif import build_sarif

NATIONAL_DEMO = Path(__file__).resolve().parents[3] / "samples" / "national_demo"


def test_sarif_has_required_top_level_structure():
    result = scan_tree(NATIONAL_DEMO, "national_demo_test")
    risks = {r.finding_id: r for r in result.risk}
    sarif = build_sarif(result.findings, risks)
    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "CipherSetu"
    assert isinstance(run["results"], list)


def test_sarif_only_covers_source_findings_with_a_line():
    result = scan_tree(NATIONAL_DEMO, "national_demo_test")
    sarif = build_sarif(result.findings)
    exported_ids = {r["properties"]["ciphersetu:finding_id"] for r in sarif["runs"][0]["results"]}
    source_with_line = {f.finding_id for f in result.findings if f.source_type == "source" and f.line is not None}
    assert exported_ids == source_with_line
    assert exported_ids, "expected at least one exportable source finding in national_demo"


def test_sarif_result_has_valid_location_and_rule_reference():
    result = scan_tree(NATIONAL_DEMO, "national_demo_test")
    sarif = build_sarif(result.findings)
    run = sarif["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    for res in run["results"]:
        assert res["ruleId"] in rule_ids
        assert res["level"] in ("error", "warning", "note", "none")
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"]
        assert loc["region"]["startLine"] >= 1


def test_sarif_severity_reflects_quantum_status():
    from app.models import CryptoFinding, EvidenceSource, QuantumStatus

    vulnerable = CryptoFinding(
        finding_id="f1", source_type="source", path="a.py", line=5, primitive="RSA",
        function="signature", confidence=0.95, evidence="rsa sign", provenance=[EvidenceSource.AST],
        quantum_status=QuantumStatus.VULNERABLE,
    )
    safe = CryptoFinding(
        finding_id="f2", source_type="source", path="b.py", line=9, primitive="ML-DSA",
        function="signature", confidence=0.95, evidence="ml-dsa sign", provenance=[EvidenceSource.AST],
        quantum_status=QuantumStatus.NOT_BROKEN_BY_KNOWN_QUANTUM_ATTACK,
    )
    sarif = build_sarif([vulnerable, safe])
    levels = {r["properties"]["ciphersetu:finding_id"]: r["level"] for r in sarif["runs"][0]["results"]}
    assert levels["f1"] == "error"
    assert levels["f2"] == "note"


def test_sarif_is_json_serializable_and_no_fabricated_external_links():
    import json
    result = scan_tree(NATIONAL_DEMO, "national_demo_test")
    sarif = build_sarif(result.findings)
    serialized = json.dumps(sarif)
    assert isinstance(serialized, str)
    # No invented "informationUri"/"helpUri" pointing at unrelated projects.
    assert "github.com/CycloneDX" not in serialized
