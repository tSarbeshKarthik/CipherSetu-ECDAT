from __future__ import annotations

from .models import CryptoFinding, MigrationCandidate, QuantumStatus

# Keywords in a finding's `function` field that indicate the cryptographic ROLE has
# actually been resolved (as opposed to only the primitive/API being known). RSA in
# particular serves both encryption/key-establishment and signature roles, so a
# recommendation must never be produced from an RSA finding unless one of these is
# present — otherwise CipherSetu would be guessing the PQC family (ML-KEM vs ML-DSA)
# rather than deriving it from evidence.
_RESOLVED_ROLE_KEYWORDS = ("sign", "verify", "encrypt", "decrypt", "agreement", "establishment")


def _is_function_resolved(function: str) -> bool:
    f = function.lower()
    return any(k in f for k in _RESOLVED_ROLE_KEYWORDS)


def _rsa_abstain(f: CryptoFinding) -> MigrationCandidate:
    return MigrationCandidate(
        current_primitive=f.primitive,
        current_function=f.function,
        candidate="ABSTAIN / FUNCTION UNRESOLVED / NEEDS CORRELATION",
        transition_mode="needs-correlation",
        security_basis=(
            "RSA is used for both encryption/key-establishment and digital signatures, and this "
            "finding's evidence does not establish which. Recommending ML-KEM or ML-DSA without "
            "that distinction would be a guess, not a derived recommendation."
        ),
        compatibility_notes=(
            "Correlate this finding with call-site evidence (e.g. RSA_sign/RSA_verify vs "
            "RSA_public_encrypt/RSA_private_decrypt, a Signature.initSign/initVerify call, or a "
            "certificate's key-usage extension) before selecting a specific post-quantum family."
        ),
        overhead_profile="context-dependent",
        implementation_effort="moderate",
        fit_score=0,
        status="abstain",
    )


def _candidate(f: CryptoFinding) -> MigrationCandidate | None:
    primitive = f.primitive.upper()
    function = f.function.lower()
    if f.quantum_status != QuantumStatus.VULNERABLE:
        return None

    if primitive in {"ECDH", "DH", "X25519", "X448"} or "key agreement" in function or "key establishment" in function:
        return MigrationCandidate(
            current_primitive=f.primitive,
            current_function=f.function,
            candidate="ML-KEM (prefer hybrid transition where protocol interoperability requires it)",
            transition_mode="hybrid-first",
            security_basis="NIST-standardised post-quantum key encapsulation",
            compatibility_notes="Protocol/library support must be validated; hybrid classical+PQC may reduce transition risk.",
            overhead_profile="moderate",
            implementation_effort="moderate",
            fit_score=91,
        )

    if primitive in {"ECDSA", "DSA", "ED25519", "ED448"} or "sign" in function:
        return MigrationCandidate(
            current_primitive=f.primitive,
            current_function=f.function,
            candidate="ML-DSA; evaluate SLH-DSA where hash-based signatures are preferred",
            transition_mode="dual-signature or staged replacement",
            security_basis="NIST-standardised post-quantum signature algorithms",
            compatibility_notes="Certificate/protocol ecosystem support and signature/key sizes must be benchmarked.",
            overhead_profile="moderate",
            implementation_effort="moderate",
            fit_score=90,
        )

    if primitive == "RSA":
        if not _is_function_resolved(function):
            return _rsa_abstain(f)
        if "sign" in function:
            cand = "ML-DSA; consider dual signatures during transition"
            mode = "dual-signature"
            basis = "Post-quantum signature replacement"
        else:
            cand = ("Redesign toward ML-KEM key establishment plus an authenticated symmetric cipher "
                    "(e.g. AES-GCM / ChaCha20-Poly1305). ML-KEM is a key encapsulation mechanism, not a "
                    "drop-in bulk-encryption replacement for RSA encryption.")
            mode = "hybrid-first"
            basis = "Post-quantum key establishment + authenticated symmetric encryption redesign"
        return MigrationCandidate(
            current_primitive=f.primitive,
            current_function=f.function,
            candidate=cand,
            transition_mode=mode,
            security_basis=basis,
            compatibility_notes="RSA serves multiple functions; confirm actual use before selecting the replacement.",
            overhead_profile="context-dependent",
            implementation_effort="high",
            fit_score=86,
            status="resolved",
        )
    return None


def recommend(findings: list[CryptoFinding]) -> list[MigrationCandidate]:
    out: list[MigrationCandidate] = []
    seen: set[tuple[str, str]] = set()
    for f in findings:
        c = _candidate(f)
        if c is None:
            continue
        key = (c.current_primitive, c.current_function)
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out
