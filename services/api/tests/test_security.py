import zipfile
from pathlib import Path

import pytest

from app.security import UnsafeArchive, safe_extract_zip


def test_rejects_path_traversal(tmp_path: Path):
    archive_path = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive_path, "w") as zf:
        zf.writestr("../escape.txt", "nope")
    destination = tmp_path / "out"
    destination.mkdir()
    with pytest.raises(UnsafeArchive):
        safe_extract_zip(archive_path, destination)


def test_no_raw_private_key_material_in_findings_or_exports():
    """Secret-redaction regression: scan output (findings, CBOM, JSON export) must
    never contain a raw PEM private-key body, only safe metadata (algorithm, key
    type/size, fingerprint, subject/issuer)."""
    import json
    from app.orchestrator import scan_tree

    root = Path(__file__).resolve().parents[3] / "samples" / "national_demo"
    result = scan_tree(root, "national_demo_redaction_test")
    serialized = json.dumps(
        {
            "findings": [f.model_dump(mode="json") for f in result.findings],
            "cbom": result.cbom,
            "graph": result.graph,
        }
    )
    forbidden_markers = ["BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "BEGIN EC PRIVATE KEY", "-----BEGIN"]
    for marker in forbidden_markers:
        assert marker not in serialized, f"raw key material marker leaked into scan output: {marker}"
