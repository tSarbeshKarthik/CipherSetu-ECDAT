from __future__ import annotations

from pathlib import Path

from app.graph import build_graph
from app.models import CryptoFinding, EvidenceSource, QuantumStatus
from app.orchestrator import scan_tree

NATIONAL_DEMO = Path(__file__).resolve().parents[3] / "samples" / "national_demo"


def _finding(source_type, path, library, primitive, function="hash", confidence=0.9, finding_id=None):
    return CryptoFinding(
        finding_id=finding_id or f"cf-{source_type}-{path}-{primitive}",
        source_type=source_type, path=path, library=library, primitive=primitive,
        function=function, confidence=confidence, evidence="ev", provenance=[EvidenceSource.AST],
        quantum_status=QuantumStatus.NOT_BROKEN_BY_KNOWN_QUANTUM_ATTACK,
    )


def test_raw_evidence_is_never_destroyed_by_correlation():
    findings = [
        _finding("source", "a.py", "OpenSSL", "SHA-256"),
        _finding("binary", "lib.so", "OpenSSL", "SHA-256"),
    ]
    graph = build_graph(findings, "app")
    raw_nodes = [n for n in graph["nodes"] if n["type"] == "cryptographic-asset"]
    assert len(raw_nodes) == 1  # same primitive/function/mode/key_size -> same raw evidence node
    use_edges = [e for e in graph["edges"] if e["relationship"] == "uses"]
    assert len(use_edges) == 2  # one per finding, not merged away
    finding_ids = {e["finding_id"] for e in use_edges}
    assert finding_ids == {f.finding_id for f in findings}


def test_cross_layer_correlation_fires_with_shared_library_and_matching_primitive():
    findings = [
        _finding("source", "a.py", "OpenSSL", "AES", finding_id="f1"),
        _finding("binary", "lib.so", "OpenSSL", "AES", finding_id="f2"),
    ]
    graph = build_graph(findings, "app")
    correlated = [n for n in graph["nodes"] if n["type"] == "correlated-asset"]
    assert len(correlated) == 1
    assert correlated[0]["library"] == "OpenSSL"
    assert correlated[0]["primitive"] == "AES"
    assert "correlation_rule" in correlated[0]
    corr_edges = [e for e in graph["edges"] if e["relationship"] == "correlates-to"]
    assert {e["finding_id"] for e in corr_edges} == {"f1", "f2"}


def test_no_correlation_without_shared_library_evidence():
    """Two unrelated AES findings that only share a primitive name (the documented
    anti-pattern: 'do NOT merge findings merely because they share RSA or AES')
    must NOT be correlated."""
    findings = [
        _finding("source", "a.py", None, "AES", finding_id="f1"),
        _finding("source", "b.py", None, "AES", finding_id="f2"),
    ]
    graph = build_graph(findings, "app")
    assert not [n for n in graph["nodes"] if n["type"] == "correlated-asset"]


def test_no_correlation_within_a_single_evidence_layer():
    """Same library+primitive but both from the SAME layer (e.g. two source files)
    is not cross-layer evidence and should not correlate."""
    findings = [
        _finding("source", "a.py", "cryptography", "RSA", finding_id="f1"),
        _finding("source", "b.py", "cryptography", "RSA", finding_id="f2"),
    ]
    graph = build_graph(findings, "app")
    assert not [n for n in graph["nodes"] if n["type"] == "correlated-asset"]


def test_container_findings_produce_image_and_layer_nodes():
    findings = [
        CryptoFinding(
            finding_id="cf-container-1", source_type="container", path="myimage.tar::app/App.java",
            primitive="AES", function="symmetric encryption", confidence=0.9, evidence="ev",
            provenance=[EvidenceSource.AST, EvidenceSource.CONTAINER],
            quantum_status=QuantumStatus.NOT_BROKEN_BY_KNOWN_QUANTUM_ATTACK,
            metadata={"container": {"image_archive": "myimage.tar", "layer_digest": "sha256:deadbeef", "layer_index": 0}},
        ),
    ]
    graph = build_graph(findings, "app")
    types = {n["type"] for n in graph["nodes"]}
    assert "container-image" in types
    assert "image-layer" in types
    image_nodes = [n for n in graph["nodes"] if n["type"] == "container-image"]
    assert image_nodes[0]["label"] == "myimage.tar"


def test_national_demo_graph_builds_and_has_expected_node_types():
    result = scan_tree(NATIONAL_DEMO, "national_demo_test")
    graph = result.graph
    types = {n["type"] for n in graph["nodes"]}
    assert {"application", "source", "binary", "certificate", "container", "dependency", "cryptographic-asset"} <= types
