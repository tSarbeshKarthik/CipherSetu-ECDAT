from __future__ import annotations

from pathlib import Path

from app.benchmark import evaluate_seeded

SEEDED = Path(__file__).resolve().parents[3] / "samples" / "seeded"


def test_expanded_seeded_corpus_perfect_on_current_engine():
    result = evaluate_seeded(SEEDED)
    # This corpus was expanded from 7 to 24 labelled cases across Python/Java/C++,
    # covering AES-CBC/GCM, RSA (keygen/signature), ECDSA, ECDH, SHA-1/256, MD5,
    # HMAC, ChaCha20 and BouncyCastle, plus 4 hard-negative files (comments, dead
    # code, similarly-named non-crypto identifiers). It is a controlled regression
    # corpus, not a production accuracy claim (see README).
    assert result["expected"] == 24
    assert result["true_positive"] == 24
    assert result["false_positive"] == 0
    assert result["false_negative"] == 0
    assert result["precision"] == 1.0
    assert result["recall"] == 1.0
    assert result["f1"] == 1.0
    assert result["forbidden_path_findings"] == []


def test_hard_negative_files_produce_zero_findings():
    from app.scanner import scan_source_tree

    findings, _, _ = scan_source_tree(SEEDED)
    hard_negative_names = {
        "python/fake_mentions.py", "python/hard_negative_names.py",
        "java/hard_negative_names.java", "cpp/hard_negative_names.cpp",
    }
    flagged = {f.path for f in findings if f.path in hard_negative_names}
    assert not flagged, f"hard-negative fixtures incorrectly flagged: {flagged}"
