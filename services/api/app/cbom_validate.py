"""Real CycloneDX 1.6 JSON Schema validation for generated CBOM documents.

This validates against the official CycloneDX 1.6 JSON Schema (vendored under
`app/schemas/cyclonedx/`, see ATTRIBUTION.md there), not a hand-rolled subset-check.
A CBOM that fails this validation is reported as invalid; callers (API, CI gate) must
not present an unvalidated document as conformant.
"""
from __future__ import annotations

import functools
import json
from pathlib import Path
from typing import Any

SCHEMA_DIR = Path(__file__).parent / "schemas" / "cyclonedx"
BOM_SCHEMA_PATH = SCHEMA_DIR / "bom-1.6.schema.json"


class CbomValidationUnavailable(RuntimeError):
    """Raised when the jsonschema library or vendored schema is not available."""


@functools.lru_cache(maxsize=1)
def _load_validator():
    try:
        import jsonschema
        from jsonschema import Draft7Validator
    except ImportError as exc:  # pragma: no cover - exercised via capability degradation
        raise CbomValidationUnavailable(f"jsonschema library not installed: {exc}") from exc

    if not BOM_SCHEMA_PATH.exists():
        raise CbomValidationUnavailable(f"vendored CycloneDX schema missing at {BOM_SCHEMA_PATH}")

    bom_schema = json.loads(BOM_SCHEMA_PATH.read_text())

    # Local, filesystem-backed resolution of the two sibling schemas the BOM schema
    # $refs (spdx.schema.json, jsf-0.82.schema.json) — no network access at validation time.
    try:
        from jsonschema.validators import RefResolver
        store = {}
        for sibling in ("spdx.schema.json", "jsf-0.82.schema.json"):
            sp = SCHEMA_DIR / sibling
            if sp.exists():
                store[sibling] = json.loads(sp.read_text())
        resolver = RefResolver(base_uri=f"{SCHEMA_DIR.as_uri()}/", referrer=bom_schema, store=store)
        validator = Draft7Validator(bom_schema, resolver=resolver)
    except ImportError:
        # jsonschema >=4.18 prefers the `referencing` library; fall back to plain validator
        # (works because our schema files sit next to each other and $ref uses relative names
        # jsonschema can still resolve via base_uri on some versions).
        validator = Draft7Validator(bom_schema)
    return validator


def cbom_validator_capability() -> dict[str, Any]:
    """Report whether real CycloneDX validation is actually active (capability health)."""
    try:
        _load_validator()
        return {"status": "AVAILABLE", "detail": "jsonschema + vendored CycloneDX 1.6 schema active"}
    except CbomValidationUnavailable as exc:
        return {"status": "UNAVAILABLE", "detail": str(exc), "fallback": "none — CBOM validity cannot be verified"}


def validate_cbom(document: dict) -> tuple[bool, list[str]]:
    """Validate a CBOM document against the real CycloneDX 1.6 JSON Schema.

    Returns (is_valid, error_messages). Never raises for a malformed *document* —
    only raises CbomValidationUnavailable if the validator itself cannot be constructed
    (missing dependency / missing vendored schema), which callers should treat as a
    capability-degradation, not a "valid" result.
    """
    validator = _load_validator()
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.path))
    if not errors:
        return True, []
    messages = []
    for e in errors[:50]:
        loc = "/".join(str(p) for p in e.path) or "<root>"
        messages.append(f"{loc}: {e.message}")
    return False, messages
