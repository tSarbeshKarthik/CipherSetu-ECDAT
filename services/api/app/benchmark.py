from __future__ import annotations

import json
from pathlib import Path

from .orchestrator import scan_tree


def evaluate_seeded(seed_dir: Path) -> dict:
    truth_path = seed_dir / "ground_truth.json"
    truth = json.loads(truth_path.read_text())
    expected = {(x["path"], x["primitive"]) for x in truth.get("expected", [])}
    ignored = {x["path"] if isinstance(x, dict) else x for x in truth.get("must_not_report", truth.get("must_not_report_paths", []))}
    scan = scan_tree(seed_dir, "seeded")
    detected = {(f.path, f.primitive) for f in scan.findings if f.source_type == "source"}
    tp = len(expected & detected)
    fp = len(detected - expected)
    fn = len(expected - detected)
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    bad_paths = sorted({f.path for f in scan.findings if f.path in ignored})
    return {
        "expected": len(expected), "detected": len(detected), "true_positive": tp,
        "false_positive": fp, "false_negative": fn,
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
        "forbidden_path_findings": bad_paths,
    }
