from __future__ import annotations

import json
from pathlib import Path

from app.cli import main

NATIONAL_DEMO = Path(__file__).resolve().parents[3] / "samples" / "national_demo"


def test_cli_fails_deterministically_on_national_demo(tmp_path, capsys):
    out_json = tmp_path / "out.json"
    exit_code = main(["scan", str(NATIONAL_DEMO), "--json", str(out_json)])
    assert exit_code == 1
    payload = json.loads(out_json.read_text())
    assert payload["policy"]["status"] == "fail"
    assert any(v["category"] == "quantum-vulnerable" for v in payload["policy"]["violations"])


def test_cli_passes_on_a_clean_tree(tmp_path):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "app.py").write_text("print('no crypto here')\n")
    exit_code = main(["scan", str(clean)])
    assert exit_code == 0


def test_cli_returns_2_for_nonexistent_path(capsys):
    exit_code = main(["scan", "/definitely/does/not/exist"])
    assert exit_code == 2
    captured = capsys.readouterr()
    assert "does not exist" in captured.err


def test_cli_can_disable_individual_gate_conditions(tmp_path):
    out_json = tmp_path / "out.json"
    exit_code = main([
        "scan", str(NATIONAL_DEMO), "--json", str(out_json),
        "--no-fail-quantum-vulnerable", "--no-fail-classically-broken", "--no-fail-invalid-cbom",
    ])
    assert exit_code == 0
    payload = json.loads(out_json.read_text())
    assert payload["policy"]["status"] == "pass"


def test_cli_writes_sarif_and_cbom_outputs(tmp_path):
    sarif_path = tmp_path / "out.sarif.json"
    cbom_path = tmp_path / "out.cbom.json"
    main(["scan", str(NATIONAL_DEMO), "--sarif", str(sarif_path), "--cbom", str(cbom_path)])
    sarif = json.loads(sarif_path.read_text())
    assert sarif["version"] == "2.1.0"
    cbom = json.loads(cbom_path.read_text())
    assert cbom["bomFormat"] == "CycloneDX"

    from app.cbom_validate import validate_cbom
    ok, errors = validate_cbom(cbom)
    assert ok, errors


def test_cli_repeated_runs_are_deterministic(tmp_path):
    out_a = tmp_path / "a.json"
    out_b = tmp_path / "b.json"
    main(["scan", str(NATIONAL_DEMO), "--json", str(out_a)])
    main(["scan", str(NATIONAL_DEMO), "--json", str(out_b)])
    a = json.loads(out_a.read_text())
    b = json.loads(out_b.read_text())
    assert a["policy"]["status"] == b["policy"]["status"]
    assert len(a["policy"]["violations"]) == len(b["policy"]["violations"])
