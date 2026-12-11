from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .knowledge import classify
from .models import CryptoFinding, EvidenceSource, QuantumStatus

CERT_SUFFIXES = {".pem", ".crt", ".cer", ".der", ".p12", ".pfx", ".key"}
MAX_MATERIAL_BYTES = 2 * 1024 * 1024
PEM_BEGIN = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----")

try:  # Structured X.509/PKCS8/PKCS12 parsing when the `cryptography` package is available.
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID
    from cryptography.exceptions import UnsupportedAlgorithm

    _CRYPTOGRAPHY_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only when the optional dep is missing.
    _CRYPTOGRAPHY_AVAILABLE = False


def _quantum_for_material(kind: str, data: bytes) -> tuple[str, QuantumStatus, str]:
    """Conservative heuristic fallback used only when structured parsing fails or is unavailable."""
    upper = data.upper()
    if b"RSA" in upper or "RSA" in kind.upper():
        return "RSA", QuantumStatus.VULNERABLE, "public-key / certificate"
    if b"EC PRIVATE KEY" in upper or b"ECDSA" in upper:
        return "ECDSA", QuantumStatus.VULNERABLE, "signature / certificate"
    return "KEY/CERTIFICATE", QuantumStatus.UNKNOWN, "key / certificate"


def _public_key_algorithm(public_key) -> tuple[str, int | None, str | None]:
    """Map a cryptography public key object to (primitive, key_size_bits, curve_name)."""
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size, None
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "ECDSA", public_key.key_size, public_key.curve.name
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", public_key.key_size, None
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "ED25519", 256, "ed25519"
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "ED448", 456, "ed448"
    if isinstance(public_key, x25519.X25519PublicKey):
        return "X25519", 256, "x25519"
    if isinstance(public_key, x448.X448PublicKey):
        return "X448", 448, "x448"
    return "UNKNOWN", None, None


def _name_str(name) -> str:
    try:
        cn = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        if cn:
            return cn[0].value
        return name.rfc4514_string()
    except Exception:
        return name.rfc4514_string() if name is not None else "unknown"


def _finding_from_certificate(cert, rel: str, data: bytes, container: str | None = None) -> CryptoFinding:
    primitive, key_size, curve = _public_key_algorithm(cert.public_key())
    k = classify(primitive)
    import datetime as _dt
    try:
        not_before = cert.not_valid_before_utc.isoformat()
        not_after = cert.not_valid_after_utc.isoformat()
        expired = cert.not_valid_after_utc < _dt.datetime.now(_dt.timezone.utc)
    except AttributeError:  # older cryptography without *_utc accessors
        not_before = cert.not_valid_before.isoformat()
        not_after = cert.not_valid_after.isoformat()
        expired = cert.not_valid_after < _dt.datetime.utcnow()

    try:
        sig_alg = cert.signature_algorithm_oid._name
    except Exception:
        sig_alg = "unknown"

    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    raw = f"cert-parsed|{rel}|{fp}".encode()
    subject = _name_str(cert.subject)
    issuer = _name_str(cert.issuer)
    metadata = {
        "material_type": "CERTIFICATE",
        "sha256": fp,
        "size_bytes": len(data),
        "subject": subject,
        "issuer": issuer,
        "not_valid_before": not_before,
        "not_valid_after": not_after,
        "expired": expired,
        "serial_number": format(cert.serial_number, "x"),
        "signature_algorithm": sig_alg,
        "self_signed": subject == issuer,
        "structured_parse": True,
    }
    if curve:
        metadata["curve"] = curve
    if container:
        metadata["container"] = container

    notes = ["Structured X.509 parse; raw key/certificate bytes are not retained in the finding."]
    if expired:
        notes.append("Certificate is expired as of scan time.")

    return CryptoFinding(
        finding_id="cf-" + hashlib.sha256(raw).hexdigest()[:16],
        source_type="certificate",
        path=rel,
        primitive=primitive,
        function="certificate / public-key",
        algorithm_family=k.family if k else primitive,
        key_size=key_size,
        confidence=0.99,
        evidence=f"X.509 certificate; subject={subject}; issuer={issuer}; sig-alg={sig_alg}",
        provenance=[EvidenceSource.CERTIFICATE],
        quantum_status=k.quantum_status if k else QuantumStatus.UNKNOWN,
        notes=notes,
        metadata=metadata,
    )


def _finding_from_private_key(key, rel: str, data: bytes, encrypted: bool, container: str | None = None) -> CryptoFinding:
    primitive, key_size, curve = _public_key_algorithm(key.public_key())
    k = classify(primitive)
    fp = hashlib.sha256(data).hexdigest()
    raw = f"privkey-parsed|{rel}|{fp}".encode()
    metadata = {
        "material_type": "PRIVATE KEY",
        "sha256": fp,
        "size_bytes": len(data),
        "encrypted": encrypted,
        "structured_parse": True,
    }
    if curve:
        metadata["curve"] = curve
    if container:
        metadata["container"] = container
    return CryptoFinding(
        finding_id="cf-" + hashlib.sha256(raw).hexdigest()[:16],
        source_type="certificate",
        path=rel,
        primitive=primitive,
        function="private key material",
        algorithm_family=k.family if k else primitive,
        key_size=key_size,
        confidence=0.99,
        evidence=f"Private key material; algorithm={primitive}; key_size={key_size or 'n/a'}",
        provenance=[EvidenceSource.CERTIFICATE],
        quantum_status=k.quantum_status if k else QuantumStatus.UNKNOWN,
        notes=["Structured key parse; only algorithm/size metadata is retained, never private key bytes."],
        metadata=metadata,
    )


def _heuristic_finding(rel: str, data: bytes, kind: str, match: bool) -> CryptoFinding:
    primitive, status, function = _quantum_for_material(kind, data)
    fp = hashlib.sha256(data).hexdigest()
    raw = f"cert|{rel}|{fp}".encode()
    return CryptoFinding(
        finding_id="cf-" + hashlib.sha256(raw).hexdigest()[:16],
        source_type="certificate",
        path=rel,
        primitive=primitive,
        function=function,
        confidence=0.96 if match else 0.82,
        evidence=f"{kind} material detected; SHA-256 fingerprint {fp[:16]}\u2026",
        provenance=[EvidenceSource.CERTIFICATE],
        quantum_status=status,
        notes=[
            "Raw key/certificate bytes are not retained in the finding.",
            "Structured X.509/PKCS8 parse failed or unavailable; falling back to header/byte heuristics only.",
        ],
        metadata={"material_type": kind, "sha256": fp, "size_bytes": len(data), "structured_parse": False},
    )


def _try_structured_parse(rel: str, data: bytes) -> list[CryptoFinding] | None:
    """Attempt real X.509/PKCS8/PKCS12 parsing.

    Returns None if nothing structured could be parsed (caller then falls back to the
    header/byte heuristic), or a list of findings if at least one structured object
    was recognised (the list may legitimately be empty only if every recognised block
    turned out to be unparsable, in which case we still signal "handled" so the caller
    does not double-report via the heuristic path).
    """
    if not _CRYPTOGRAPHY_AVAILABLE:
        return None
    out: list[CryptoFinding] = []
    handled = False

    # PEM: a file can contain multiple blocks (chain + key), parse each independently.
    for m in PEM_BEGIN.finditer(data):
        label = m.group(1).decode(errors="replace").strip()
        block_start = m.start()
        end_marker = f"-----END {label}-----".encode()
        block_end = data.find(end_marker, m.end())
        if block_end == -1:
            continue
        block = data[block_start:block_end + len(end_marker)]
        try:
            if label == "CERTIFICATE":
                cert = x509.load_pem_x509_certificate(block)
                out.append(_finding_from_certificate(cert, rel, block))
                handled = True
            elif label in {"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"}:
                try:
                    key = serialization.load_pem_private_key(block, password=None)
                    out.append(_finding_from_private_key(key, rel, block, encrypted=False))
                    handled = True
                except TypeError:
                    # Encrypted key: record that encrypted private-key material is present
                    # without attempting to guess or brute-force a password.
                    fp = hashlib.sha256(block).hexdigest()
                    raw = f"privkey-encrypted|{rel}|{fp}".encode()
                    out.append(CryptoFinding(
                        finding_id="cf-" + hashlib.sha256(raw).hexdigest()[:16],
                        source_type="certificate", path=rel, primitive="KEY/CERTIFICATE",
                        function="encrypted private key material", confidence=0.9,
                        evidence="Password-protected private key; algorithm not determined without credentials.",
                        provenance=[EvidenceSource.CERTIFICATE], quantum_status=QuantumStatus.UNKNOWN,
                        notes=["Private key is encrypted; CipherSetu never attempts to decrypt or brute-force credentials."],
                        metadata={"material_type": "PRIVATE KEY", "sha256": fp, "size_bytes": len(block),
                                  "encrypted": True, "structured_parse": True},
                    ))
                    handled = True
            elif label == "PUBLIC KEY":
                pub = serialization.load_pem_public_key(block)
                primitive, key_size, curve = _public_key_algorithm(pub)
                k = classify(primitive)
                fp = hashlib.sha256(block).hexdigest()
                raw = f"pubkey-parsed|{rel}|{fp}".encode()
                meta = {"material_type": "PUBLIC KEY", "sha256": fp, "size_bytes": len(block), "structured_parse": True}
                if curve:
                    meta["curve"] = curve
                out.append(CryptoFinding(
                    finding_id="cf-" + hashlib.sha256(raw).hexdigest()[:16],
                    source_type="certificate", path=rel, primitive=primitive,
                    function="public key material",
                    algorithm_family=k.family if k else primitive,
                    key_size=key_size, confidence=0.99,
                    evidence=f"Public key material; algorithm={primitive}; key_size={key_size or 'n/a'}",
                    provenance=[EvidenceSource.CERTIFICATE],
                    quantum_status=k.quantum_status if k else QuantumStatus.UNKNOWN,
                    notes=["Structured key parse."], metadata=meta,
                ))
                handled = True
        except (ValueError, UnsupportedAlgorithm):
            # Malformed/synthetic PEM block (e.g. demo/placeholder material): let the
            # caller fall back to the byte/header heuristic rather than abstaining silently.
            continue

    if handled:
        return out

    # DER certificate (no PEM markers): try raw DER x509 first, then PKCS12.
    if data[:1] == b"\x30":
        try:
            cert = x509.load_der_x509_certificate(data)
            return [_finding_from_certificate(cert, rel, data)]
        except (ValueError, UnsupportedAlgorithm):
            pass

    if len(data) > 4:
        try:
            key, cert, chain = pkcs12.load_key_and_certificates(data, password=None)
            found: list[CryptoFinding] = []
            if cert is not None:
                found.append(_finding_from_certificate(cert, rel, data, container="pkcs12"))
            for extra in chain or []:
                found.append(_finding_from_certificate(extra, rel, data, container="pkcs12-chain"))
            if key is not None:
                found.append(_finding_from_private_key(key, rel, data, encrypted=False, container="pkcs12"))
            if found:
                return found
        except (ValueError, TypeError, KeyError):
            pass

    return None


def scan_certificates(root: Path) -> list[CryptoFinding]:
    out: list[CryptoFinding] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        try:
            if path.stat().st_size > MAX_MATERIAL_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        suffix_match = path.suffix.lower() in CERT_SUFFIXES
        match = PEM_BEGIN.search(data[:128 * 1024])
        if not suffix_match and not match:
            continue
        rel = path.relative_to(root).as_posix()

        structured = _try_structured_parse(rel, data)
        if structured is not None:
            out.extend(structured)
            continue

        kind = match.group(1).decode(errors="replace") if match else path.suffix.lstrip(".").upper()
        out.append(_heuristic_finding(rel, data, kind, bool(match)))
    return sorted(out, key=lambda f: (f.path, f.finding_id))
