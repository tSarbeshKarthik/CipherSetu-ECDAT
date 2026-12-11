from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone

from .models import CryptoFinding

CBOM_SCHEMA_VERSION = "cyclonedx-1.6"

# Cross-checked against the official CycloneDX 1.6 schema's
# cryptoProperties.algorithmProperties.primitive enum (see
# app/schemas/cyclonedx/bom-1.6.schema.json). ML-KEM is a KEM, not a generic
# key-agreement primitive -- this was flagged as unverified in HANDOFF.md and is now fixed.
PRIMITIVE_MAP = {
    "AES": "block-cipher", "3DES": "block-cipher", "DES": "block-cipher", "RC4": "stream-cipher",
    "CHACHA20": "stream-cipher", "XSALSA20": "stream-cipher", "SALSA20": "stream-cipher",
    "RSA": "pke", "DSA": "signature", "ECDSA": "signature", "ECDH": "key-agree", "DH": "key-agree",
    "ED25519": "signature", "ED448": "signature", "X25519": "key-agree", "X448": "key-agree",
    "SHA-1": "hash", "SHA-256": "hash", "SHA-384": "hash", "SHA-512": "hash", "MD5": "hash",
    "BLAKE2B": "hash", "BLAKE2S": "hash",
    "HMAC": "mac",
    "ML-KEM": "kem", "ML-DSA": "signature", "SLH-DSA": "signature",
}

# Cross-checked against the schema's cryptoFunctions enum:
# generate, keygen, encrypt, decrypt, digest, tag, keyderive, sign, verify,
# encapsulate, decapsulate, other, unknown.
# "message authentication" previously (incorrectly) included "verify"; CipherSetu's
# evidence does not distinguish MAC-generate from MAC-verify, so it is reported as
# "tag" only, with "other"/"unknown" as genuinely-unknown-direction fallbacks rather
# than guessing.
FUNCTION_MAP = {
    "hash": ["digest"],
    "signature": ["sign", "verify"],
    "key generation": ["keygen"],
    "key agreement": ["other"],  # no exact ECDH/DH "agree" enum value exists in CycloneDX 1.6
    "key encapsulation": ["encapsulate", "decapsulate"],
    "symmetric encryption": ["encrypt", "decrypt"],
    "public-key encryption": ["encrypt", "decrypt"],
    "public-key / signature": ["encrypt", "decrypt", "sign", "verify"],
    "encryption": ["encrypt"],
    "decryption": ["decrypt"],
    "signing": ["sign"],
    "signature verification": ["verify"],
    "message authentication": ["tag"],
    "certificate / public-key": ["other"],
    "private key material": ["other"],
    "public key material": ["other"],
    "unknown / unresolved": ["unknown"],
}

_VALID_MODES = {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"}


def _safe_mode(mode: str | None) -> str | None:
    """Map a free-text mode string onto the CycloneDX 1.6 mode enum, or drop it.

    Never emits a value outside the schema enum: an unrecognised mode is omitted
    (not guessed) so the CBOM stays schema-valid.
    """
    if not mode:
        return None
    m = mode.lower().split("/")[0].strip()
    return m if m in _VALID_MODES else None


def _bom_ref(kind: str, identifier: str) -> str:
    return f"{kind}/{identifier}"


def build_cbom(
    findings: list[CryptoFinding],
    application_name: str = "scanned-application",
    deterministic: bool = False,
    engine_version: str = "1.0.0-dev",
) -> dict:
    """Build a CycloneDX-1.6-conformant CBOM.

    deterministic=True produces a stable serialNumber and timestamp derived from the
    finding content itself, so identical input produces byte-identical output (needed
    for meaningful diffing / repeat-generation tests). deterministic=False (default,
    preserves prior behaviour for existing callers) uses a fresh UUID4 and wall-clock
    timestamp, matching CycloneDX's "every generated BOM SHOULD have a unique serial
    number" guidance for that use case.
    """
    components: list[dict] = []
    seen: set[str] = set()
    # Stable ordering is a prerequisite for deterministic output regardless of the
    # order findings arrived in.
    ordered = sorted(
        findings,
        key=lambda f: (f.source_type, f.path, f.line or 0, f.primitive, f.function, f.finding_id),
    )
    for finding in ordered:
        if finding.primitive == "CRYPTO-LIBRARY":
            key = f"lib|{finding.library}|{finding.version}"
            if key in seen:
                continue
            seen.add(key)
            components.append({
                "type": "library",
                "name": finding.library or "unknown-crypto-library",
                "version": finding.version or "unknown",
                "bom-ref": _bom_ref("library", finding.finding_id),
                "properties": [
                    {"name": "ciphersetu:source:path", "value": finding.path},
                    {"name": "ciphersetu:source:type", "value": finding.source_type},
                    {"name": "ciphersetu:confidence", "value": f"{finding.confidence:.2f}"},
                ],
            })
            continue

        if finding.source_type == "certificate" and (finding.metadata or {}).get("material_type") == "CERTIFICATE":
            key = f"cert|{finding.path}|{finding.evidence[:80]}"
            if key in seen:
                continue
            seen.add(key)
            meta = finding.metadata or {}
            cert_props: dict = {}
            if meta.get("subject"):
                cert_props["subjectName"] = str(meta["subject"])[:512]
            if meta.get("issuer"):
                cert_props["issuerName"] = str(meta["issuer"])[:512]
            if meta.get("not_valid_before"):
                cert_props["notValidBefore"] = str(meta["not_valid_before"])
            if meta.get("not_valid_after"):
                cert_props["notValidAfter"] = str(meta["not_valid_after"])
            cert_props["certificateFormat"] = meta.get("format", "X.509")
            components.append({
                "type": "cryptographic-asset",
                "name": f"certificate:{finding.path.split('/')[-1]}",
                "bom-ref": _bom_ref("crypto/certificate", finding.finding_id),
                "cryptoProperties": {"assetType": "certificate", "certificateProperties": cert_props},
                "properties": [
                    {"name": "ciphersetu:source:path", "value": finding.path},
                    {"name": "ciphersetu:confidence", "value": f"{finding.confidence:.2f}"},
                    {"name": "ciphersetu:quantum-status", "value": finding.quantum_status.value},
                ],
            })
            continue

        key = f"{finding.primitive}|{finding.mode}|{finding.key_size}|{finding.function}"
        if key in seen:
            continue
        seen.add(key)
        name = finding.primitive
        if finding.key_size:
            name += f"-{finding.key_size}"
        if finding.mode:
            name += f"-{finding.mode.upper()}"

        algorithm_properties: dict = {
            "primitive": PRIMITIVE_MAP.get(finding.primitive, "unknown"),
            "executionEnvironment": "software-plain-ram",
            "implementationPlatform": "generic",
            "certificationLevel": ["none"],
            "cryptoFunctions": FUNCTION_MAP.get(finding.function, ["unknown"]),
        }
        if finding.key_size:
            algorithm_properties["parameterSetIdentifier"] = str(finding.key_size)
        safe_mode = _safe_mode(finding.mode)
        if safe_mode:
            algorithm_properties["mode"] = safe_mode

        props = {"assetType": "algorithm", "algorithmProperties": algorithm_properties}
        # CipherSetu-specific metadata (e.g. algorithm_family, a free-text label that is
        # NOT part of the CycloneDX algorithmProperties enum set) goes in the legal,
        # schema-defined `properties` name/value extension mechanism instead of being
        # invented inside a schema-defined object -- this is what made the previous CBOM
        # only "shaped" rather than conformant.
        component_properties = [
            {"name": "ciphersetu:source:path", "value": finding.path},
            {"name": "ciphersetu:source:line", "value": str(finding.line or "")},
            {"name": "ciphersetu:confidence", "value": f"{finding.confidence:.2f}"},
            {"name": "ciphersetu:quantum-status", "value": finding.quantum_status.value},
            {"name": "ciphersetu:source:type", "value": finding.source_type},
        ]
        if finding.algorithm_family:
            component_properties.append({"name": "ciphersetu:algorithm-family", "value": finding.algorithm_family})
        if finding.mode and not safe_mode:
            # preserve the original (non-enum) mode text CipherSetu observed, without
            # forcing it into the schema's constrained mode enum
            component_properties.append({"name": "ciphersetu:raw-mode", "value": finding.mode})

        components.append({
            "type": "cryptographic-asset",
            "name": name,
            "bom-ref": _bom_ref("crypto/algorithm", finding.finding_id),
            "cryptoProperties": props,
            "properties": component_properties,
        })

    if deterministic:
        # Derive a stable RFC-4122-shaped serial number from the content itself so that
        # identical input -> identical serialNumber, enabling byte-for-byte diffing.
        digest = hashlib.sha256(
            (application_name + "|" + "|".join(c.get("bom-ref", "") for c in components)).encode()
        ).hexdigest()
        stable_uuid = str(uuid.UUID(digest[:32]))
        serial = f"urn:uuid:{stable_uuid}"
        timestamp = "1970-01-01T00:00:00Z"
    else:
        serial = f"urn:uuid:{uuid.uuid4()}"
        timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {"type": "application", "name": application_name, "version": "unknown"},
            "tools": {"components": [{"type": "application", "name": "CipherSetu ECDAT", "version": engine_version}]},
        },
        "components": components,
    }
