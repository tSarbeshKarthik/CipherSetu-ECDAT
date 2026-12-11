from app.change_control import diff_cbom, evaluate_policy
from app.models import CryptoFinding, EvidenceSource, QuantumStatus


def test_cbom_diff():
    before = {"components": [{"type":"library","name":"openssl","version":"1","bom-ref":"a"}]}
    after = {"components": [
        {"type":"library","name":"openssl","version":"1","bom-ref":"a"},
        {"type":"cryptographic-asset","name":"RSA","bom-ref":"b"},
    ]}
    d = diff_cbom(before, after)
    assert d["summary"] == {"added":1,"removed":0,"unchanged":1}


def test_policy_gate():
    f = CryptoFinding(
        finding_id="x", path="a.py", primitive="RSA", function="signature", confidence=0.98,
        evidence="rsa", provenance=[EvidenceSource.AST], quantum_status=QuantumStatus.VULNERABLE
    )
    result = evaluate_policy([f])
    assert result["status"] == "fail"
    assert len(result["violations"]) == 1
