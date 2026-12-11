from __future__ import annotations

from dataclasses import dataclass
from .models import QuantumStatus


@dataclass(frozen=True)
class AlgorithmKnowledge:
    family: str
    function: str
    quantum_status: QuantumStatus
    primitive: str
    note: str


KNOWLEDGE: dict[str, AlgorithmKnowledge] = {
    "RSA": AlgorithmKnowledge("RSA", "public-key / signature", QuantumStatus.VULNERABLE, "pke", "RSA is vulnerable to Shor's algorithm once a cryptographically relevant quantum computer exists."),
    "DSA": AlgorithmKnowledge("DSA", "signature", QuantumStatus.VULNERABLE, "signature", "Finite-field discrete-log signatures are vulnerable to Shor's algorithm."),
    "ECDSA": AlgorithmKnowledge("ECDSA", "signature", QuantumStatus.VULNERABLE, "signature", "Elliptic-curve discrete logarithm is vulnerable to Shor's algorithm."),
    "ECDH": AlgorithmKnowledge("ECDH", "key agreement", QuantumStatus.VULNERABLE, "key-agree", "Elliptic-curve key agreement is vulnerable to Shor's algorithm."),
    "DH": AlgorithmKnowledge("DH", "key agreement", QuantumStatus.VULNERABLE, "key-agree", "Finite-field Diffie-Hellman is vulnerable to Shor's algorithm."),
    "AES": AlgorithmKnowledge("AES", "symmetric encryption", QuantumStatus.PARTIALLY_AFFECTED, "block-cipher", "Grover's algorithm changes the brute-force security margin; AES is not broken like RSA/ECC."),
    "3DES": AlgorithmKnowledge("3DES", "symmetric encryption", QuantumStatus.PARTIALLY_AFFECTED, "block-cipher", "Legacy symmetric cipher; migration is recommended independently of quantum risk."),
    "CHACHA20": AlgorithmKnowledge("ChaCha20", "symmetric encryption", QuantumStatus.PARTIALLY_AFFECTED, "stream-cipher", "Grover's algorithm changes the brute-force security margin; ChaCha20 is not broken like RSA/ECC."),
    "HMAC": AlgorithmKnowledge("HMAC", "message authentication", QuantumStatus.PARTIALLY_AFFECTED, "mac", "HMAC's security follows its underlying hash function; not directly broken by known quantum attacks but should use a modern hash."),
    "DES": AlgorithmKnowledge("DES", "symmetric encryption", QuantumStatus.PARTIALLY_AFFECTED, "block-cipher", "DES is obsolete and insecure regardless of quantum computing."),
    "MD5": AlgorithmKnowledge("MD5", "hash", QuantumStatus.PARTIALLY_AFFECTED, "hash", "MD5 is cryptographically broken against classical collision attacks and should be replaced regardless of quantum risk."),
    "SHA-1": AlgorithmKnowledge("SHA-1", "hash", QuantumStatus.PARTIALLY_AFFECTED, "hash", "SHA-1 is deprecated due to classical collision attacks and should be replaced."),
    "SHA-256": AlgorithmKnowledge("SHA-2", "hash", QuantumStatus.PARTIALLY_AFFECTED, "hash", "Quantum search reduces generic preimage security margin, but does not directly break SHA-256."),
    "SHA-384": AlgorithmKnowledge("SHA-2", "hash", QuantumStatus.PARTIALLY_AFFECTED, "hash", "Quantum search changes generic security margin; SHA-384 remains a strong modern hash."),
    "SHA-512": AlgorithmKnowledge("SHA-2", "hash", QuantumStatus.PARTIALLY_AFFECTED, "hash", "Quantum search reduces generic preimage security margin, but does not directly break SHA-512."),
    "ED25519": AlgorithmKnowledge("EdDSA", "signature", QuantumStatus.VULNERABLE, "signature", "Edwards-curve signatures rely on the elliptic-curve discrete-log problem and are vulnerable to Shor's algorithm."),
    "ED448": AlgorithmKnowledge("EdDSA", "signature", QuantumStatus.VULNERABLE, "signature", "Edwards-curve signatures rely on the elliptic-curve discrete-log problem and are vulnerable to Shor's algorithm."),
    "X25519": AlgorithmKnowledge("ECDH", "key agreement", QuantumStatus.VULNERABLE, "key-agree", "Curve25519 key agreement is elliptic-curve Diffie-Hellman and is vulnerable to Shor's algorithm."),
    "X448": AlgorithmKnowledge("ECDH", "key agreement", QuantumStatus.VULNERABLE, "key-agree", "Curve448 key agreement is elliptic-curve Diffie-Hellman and is vulnerable to Shor's algorithm."),
    "ML-KEM": AlgorithmKnowledge("ML-KEM", "key agreement", QuantumStatus.NOT_BROKEN_BY_KNOWN_QUANTUM_ATTACK, "key-agree", "NIST-standardised post-quantum key encapsulation mechanism."),
    "ML-DSA": AlgorithmKnowledge("ML-DSA", "signature", QuantumStatus.NOT_BROKEN_BY_KNOWN_QUANTUM_ATTACK, "signature", "NIST-standardised post-quantum digital signature algorithm."),
    "SLH-DSA": AlgorithmKnowledge("SLH-DSA", "signature", QuantumStatus.NOT_BROKEN_BY_KNOWN_QUANTUM_ATTACK, "signature", "NIST-standardised stateless hash-based post-quantum digital signature algorithm."),
    "XSALSA20": AlgorithmKnowledge("XSalsa20-Poly1305", "symmetric encryption", QuantumStatus.PARTIALLY_AFFECTED, "stream-cipher", "libsodium's secretbox/box construction; Grover's algorithm changes the brute-force margin but it is not broken like RSA/ECC."),
    "BLAKE2B": AlgorithmKnowledge("BLAKE2b", "hash", QuantumStatus.PARTIALLY_AFFECTED, "hash", "Quantum search reduces generic preimage security margin, but does not directly break BLAKE2b."),
}


def classify(name: str) -> AlgorithmKnowledge | None:
    return KNOWLEDGE.get(name.upper()) or KNOWLEDGE.get(name)
