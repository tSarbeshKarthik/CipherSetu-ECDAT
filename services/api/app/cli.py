"""CipherSetu CI policy gate CLI.

Usage:
    python -m app.cli scan <path> [--min-confidence 0.8] [--json out.json]
                                   [--sarif out.sarif.json] [--no-fail-classically-broken]
                                   [--no-fail-quantum-vulnerable] [--no-fail-invalid-cbom]

Exit codes (deterministic, safe for CI):
    0  policy PASS
    1  policy FAIL (violations found)
    2  scan could not be completed (bad path, internal error) -- distinct from a
       policy failure, so CI pipelines can tell "your crypto failed policy" apart
       from "the scanner itself broke".
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .benchmark import evaluate_seeded
from .cbom_validate import CbomValidationUnavailable, validate_cbom
from .change_control import evaluate_policy
from .models import BusinessContext
from .orchestrator import scan_tree
from .sarif import build_sarif


def run_scan_command(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.exists():
        print(f"error: path does not exist: {root}", file=sys.stderr)
        return 2

    try:
        result = scan_tree(
            root, application_name=root.name, business_context=BusinessContext(),
            quantum_horizon_years=args.quantum_horizon_years, deterministic_cbom=True,
        )
    except Exception as exc:  # noqa: BLE001 - CLI boundary: report, don't crash CI with a traceback
        print(f"error: scan failed: {exc}", file=sys.stderr)
        return 2

    try:
        cbom_valid, cbom_errors = validate_cbom(result.cbom)
    except CbomValidationUnavailable as exc:
        print(f"warning: CBOM validator unavailable ({exc}); treating CBOM as invalid for policy purposes", file=sys.stderr)
        cbom_valid, cbom_errors = False, [str(exc)]

    policy_result = evaluate_policy(
        result.findings,
        fail_on_new_quantum_vulnerable=not args.no_fail_quantum_vulnerable,
        min_confidence=args.min_confidence,
        risk_results=result.risk,
        cbom_valid=cbom_valid,
        fail_on_classically_broken=not args.no_fail_classically_broken,
        fail_on_invalid_cbom=not args.no_fail_invalid_cbom,
    )

    print(json.dumps({
        "status": policy_result["status"],
        "violation_count": len(policy_result["violations"]),
        "needs_investigation_count": len(policy_result["needs_investigation"]),
        "cbom_valid": cbom_valid,
        "findings_count": len(result.findings),
    }, indent=2))

    if policy_result["violations"]:
        print("\nViolations:", file=sys.stderr)
        for v in policy_result["violations"]:
            print(f"  [{v.get('category', 'policy')}] {v.get('path')}:{v.get('line')} {v.get('primitive')} - {v['reason']}", file=sys.stderr)

    if args.json:
        Path(args.json).write_text(json.dumps({
            "policy": policy_result,
            "summary": result.summary.model_dump(),
            "findings": [f.model_dump(mode="json") for f in result.findings],
            "risk": [r.model_dump(mode="json") for r in result.risk],
            "cbom_valid": cbom_valid,
            "cbom_validation_errors": cbom_errors,
        }, indent=2))

    if args.sarif:
        risks_by_id = {r.finding_id: r for r in result.risk}
        Path(args.sarif).write_text(json.dumps(build_sarif(result.findings, risks_by_id), indent=2))

    if args.cbom:
        Path(args.cbom).write_text(json.dumps(result.cbom, indent=2))

    return 1 if policy_result["status"] == "fail" else 0



def run_benchmark_command(args: argparse.Namespace) -> int:
    seed_dir = Path(args.path)
    if not seed_dir.exists():
        print(f"error: benchmark corpus does not exist: {seed_dir}", file=sys.stderr)
        return 2
    try:
        result = evaluate_seeded(seed_dir)
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"error: benchmark failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ciphersetu", description="CipherSetu ECDAT CI policy gate")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Scan a directory and apply the CI policy gate")
    scan_cmd.add_argument("path", type=str)
    scan_cmd.add_argument("--min-confidence", type=float, default=0.80)
    scan_cmd.add_argument("--quantum-horizon-years", type=float, default=10.0)
    scan_cmd.add_argument("--no-fail-quantum-vulnerable", action="store_true")
    scan_cmd.add_argument("--no-fail-classically-broken", action="store_true")
    scan_cmd.add_argument("--no-fail-invalid-cbom", action="store_true")
    scan_cmd.add_argument("--json", type=str, default=None)
    scan_cmd.add_argument("--sarif", type=str, default=None)
    scan_cmd.add_argument("--cbom", type=str, default=None)

    benchmark_cmd = sub.add_parser("benchmark", help="Evaluate the controlled labelled regression corpus")
    benchmark_cmd.add_argument(
        "path",
        nargs="?",
        default=str(Path(__file__).resolve().parents[3] / "samples" / "seeded"),
        help="Path to the controlled benchmark corpus (defaults to repository samples/seeded)",
    )

    args = parser.parse_args(argv)
    if args.command == "scan":
        return run_scan_command(args)
    if args.command == "benchmark":
        return run_benchmark_command(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
