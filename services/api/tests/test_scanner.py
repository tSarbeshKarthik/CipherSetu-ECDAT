from pathlib import Path

from app.scanner import scan_source_tree


def test_seeded_corpus_detects_real_usage_and_ignores_plain_mentions():
    root = Path(__file__).resolve().parents[3] / "samples" / "seeded"
    findings, considered, scanned = scan_source_tree(root)
    assert scanned >= 4

    primitives = [f.primitive for f in findings]
    assert "RSA" in primitives
    assert "AES" in primitives
    assert "SHA-256" in primitives

    # The negative fixture only contains comments/strings and must not produce a finding.
    assert not any(f.path.endswith("fake_mentions.py") for f in findings)

    # Evidence must be traceable.
    assert all(f.path and f.evidence and f.confidence > 0 for f in findings)
