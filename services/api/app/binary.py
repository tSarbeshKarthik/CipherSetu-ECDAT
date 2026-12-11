from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .knowledge import classify
from .models import CryptoFinding, EvidenceSource, QuantumStatus

MAX_BINARY_BYTES = 80 * 1024 * 1024
MAGICS = {
    b"\x7fELF": "ELF",
    b"MZ": "PE",
    b"PK\x03\x04": "ZIP/JAR",
    b"\xfe\xed\xfa\xce": "MACHO",
    b"\xfe\xed\xfa\xcf": "MACHO",
    b"\xce\xfa\xed\xfe": "MACHO",
    b"\xcf\xfa\xed\xfe": "MACHO",
    b"\xca\xfe\xba\xbe": "MACHO-FAT",
}

# Byte/string-level fallback used when a file cannot be structurally parsed (stripped,
# truncated, unsupported architecture, or not actually a valid binary of its claimed type).
PATTERNS = {
    b"libssl": ("CRYPTO-LIBRARY", "OpenSSL", "dependency"),
    b"libcrypto": ("CRYPTO-LIBRARY", "OpenSSL", "dependency"),
    b"libsodium": ("CRYPTO-LIBRARY", "libsodium", "dependency"),
    b"libgcrypt": ("CRYPTO-LIBRARY", "libgcrypt", "dependency"),
    b"gnutls": ("CRYPTO-LIBRARY", "GnuTLS", "dependency"),
    b"mbedtls": ("CRYPTO-LIBRARY", "mbedTLS", "dependency"),
    b"EVP_PKEY_RSA": ("RSA", "OpenSSL", "public-key / signature"),
    b"RSA_public_encrypt": ("RSA", "OpenSSL", "public-key encryption"),
    b"RSA_generate_key": ("RSA", "OpenSSL", "key generation"),
    b"EVP_aes_256_gcm": ("AES", "OpenSSL", "symmetric encryption"),
    b"EVP_aes_128_gcm": ("AES", "OpenSSL", "symmetric encryption"),
    b"EVP_sha256": ("SHA-256", "OpenSSL", "hash"),
    b"EVP_sha1": ("SHA-1", "OpenSSL", "hash"),
    b"EVP_sha384": ("SHA-384", "OpenSSL", "hash"),
    b"EVP_sha512": ("SHA-512", "OpenSSL", "hash"),
    b"ECDSA_do_sign": ("ECDSA", "OpenSSL", "signature"),
    b"ECDH_compute_key": ("ECDH", "OpenSSL", "key agreement"),
    b"EVP_chacha20": ("CHACHA20", "OpenSSL", "symmetric encryption"),
    b"MD5_Init": ("MD5", "OpenSSL", "hash"),
}

# Structured evidence: exact dynamic-symbol names resolved from a parsed import table
# (ELF dynamic symbols, PE import-table entries). Far stronger evidence than a raw byte
# match because it proves the binary actually references the symbol at the linkage level.
SYMBOL_RULES: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"^RSA_(generate_key|new)"), "RSA", "key generation"),
    (re.compile(r"^RSA_(public_encrypt|private_decrypt)"), "RSA", "public-key encryption"),
    (re.compile(r"^RSA_sign"), "RSA", "signature"),
    (re.compile(r"^EVP_PKEY_derive"), "ECDH", "key agreement"),
    (re.compile(r"^ECDH_"), "ECDH", "key agreement"),
    (re.compile(r"^ECDSA_"), "ECDSA", "signature"),
    (re.compile(r"^EC_KEY_(generate_key|new)"), "ECDSA", "key generation"),
    (re.compile(r"^EVP_aes_\d+_gcm"), "AES", "symmetric encryption"),
    (re.compile(r"^EVP_aes_\d+_(cbc|ctr|ecb|ofb|cfb)"), "AES", "symmetric encryption"),
    (re.compile(r"^AES_(encrypt|decrypt|set_encrypt_key|set_decrypt_key)"), "AES", "symmetric encryption"),
    (re.compile(r"^EVP_des_ede3"), "3DES", "symmetric encryption"),
    (re.compile(r"^DES_(encrypt|ecb_encrypt|set_key)"), "DES", "symmetric encryption"),
    (re.compile(r"^EVP_chacha20"), "CHACHA20", "symmetric encryption"),
    (re.compile(r"^(crypto_stream_chacha20|crypto_secretbox)"), "CHACHA20", "symmetric encryption"),
    (re.compile(r"^(EVP_sha256|SHA256(_Init)?)$"), "SHA-256", "hash"),
    (re.compile(r"^(EVP_sha1|SHA1(_Init)?)$"), "SHA-1", "hash"),
    (re.compile(r"^(EVP_sha384|SHA384(_Init)?)$"), "SHA-384", "hash"),
    (re.compile(r"^(EVP_sha512|SHA512(_Init)?)$"), "SHA-512", "hash"),
    (re.compile(r"^(MD5|MD5_Init)$"), "MD5", "hash"),
    (re.compile(r"^(HMAC|HMAC_Init|HMAC_Update|HMAC_Final)$"), "HMAC", "message authentication"),
    (re.compile(r"^crypto_sign_ed25519"), "ED25519", "signature"),
    (re.compile(r"^crypto_box_curve25519|^crypto_scalarmult_curve25519"), "X25519", "key agreement"),
]

# Dynamic library dependency names that indicate a cryptographic provider is linked in,
# independent of which specific symbols could be resolved (e.g. stripped binaries).
KNOWN_CRYPTO_LIBRARIES = {
    "libssl": "OpenSSL", "libcrypto": "OpenSSL",
    "libsodium": "libsodium",
    "libgcrypt": "libgcrypt",
    "libgnutls": "GnuTLS",
    "libmbedtls": "mbedTLS", "libmbedcrypto": "mbedTLS",
    "libwolfssl": "wolfSSL",
    "bcrypt.dll": "Windows CNG", "ncrypt.dll": "Windows CNG",
    "crypt32.dll": "Windows CryptoAPI",
    "advapi32.dll": "Windows CryptoAPI (legacy)",
}


def _is_candidate(path: Path) -> tuple[bool, str]:
    try:
        if path.stat().st_size > MAX_BINARY_BYTES:
            return False, ""
        head = path.read_bytes()[:4]
    except OSError:
        return False, ""
    for magic, fmt in MAGICS.items():
        if head.startswith(magic):
            return True, fmt
    if path.suffix.lower() in {".so", ".dll", ".dylib", ".exe", ".jar", ".war", ".a"}:
        return True, path.suffix.lower().lstrip(".").upper()
    return False, ""


def _heuristic_findings(rel: str, data: bytes, fmt: str, skip_primitives: set[str]) -> list[CryptoFinding]:
    out: list[CryptoFinding] = []
    for needle, (primitive, library, function) in PATTERNS.items():
        if primitive in skip_primitives:
            continue
        idx = data.find(needle)
        if idx < 0:
            continue
        k = classify(primitive)
        status = k.quantum_status if k else QuantumStatus.UNKNOWN
        raw = f"binary|{rel}|{primitive}|{idx}".encode()
        out.append(CryptoFinding(
            finding_id="cf-" + hashlib.sha256(raw).hexdigest()[:16],
            source_type="binary",
            path=rel,
            library=library,
            primitive=primitive,
            function=function,
            algorithm_family=k.family if k else primitive,
            confidence=0.88 if primitive != "CRYPTO-LIBRARY" else 0.80,
            evidence=f"{fmt} binary contains symbol/string {needle.decode(errors='replace')} at offset {idx}",
            provenance=[EvidenceSource.BINARY],
            quantum_status=status,
            notes=[k.note] if k else ["Binary-level string/byte evidence; correlate with source/dependency findings."],
            metadata={"binary_format": fmt, "offset": idx, "size_bytes": len(data), "structured_parse": False},
        ))
    return out


def _lief_libraries(binary) -> list[str]:
    try:
        return [str(lib) for lib in binary.libraries]
    except Exception:
        return []


def _lief_symbols(binary) -> list[str]:
    names: set[str] = set()
    for attr in ("dynamic_symbols", "exported_functions", "imported_functions"):
        try:
            for sym in getattr(binary, attr):
                name = getattr(sym, "name", sym) if not isinstance(sym, str) else sym
                if name:
                    names.add(str(name))
        except Exception:
            continue
    return sorted(names)


def _lief_findings(rel: str, data: bytes, fmt: str, binary) -> tuple[list[CryptoFinding], set[str]]:
    """Return (findings, primitives_found) from a structurally parsed binary."""
    out: list[CryptoFinding] = []
    matched_primitives: set[str] = set()

    libraries = _lief_libraries(binary)
    for lib in libraries:
        lib_lower = lib.lower()
        for token, friendly in KNOWN_CRYPTO_LIBRARIES.items():
            if token in lib_lower:
                raw = f"binary-lief-lib|{rel}|{lib}".encode()
                out.append(CryptoFinding(
                    finding_id="cf-" + hashlib.sha256(raw).hexdigest()[:16],
                    source_type="binary", path=rel, library=friendly,
                    primitive="CRYPTO-LIBRARY", function="dependency",
                    confidence=0.93,
                    evidence=f"{fmt} binary dynamically links against {lib}",
                    provenance=[EvidenceSource.BINARY], quantum_status=QuantumStatus.UNKNOWN,
                    notes=["Resolved from the binary's import/dependency table; correlate with primitive-level findings."],
                    metadata={"binary_format": fmt, "size_bytes": len(data), "imported_library": lib, "structured_parse": True},
                ))
                matched_primitives.add("CRYPTO-LIBRARY")
                break

    symbols = _lief_symbols(binary)
    matched_symbols_by_primitive: dict[str, list[str]] = {}
    for symbol in symbols:
        for pattern, primitive, function in SYMBOL_RULES:
            if pattern.match(symbol):
                matched_symbols_by_primitive.setdefault(f"{primitive}|{function}", []).append(symbol)
                break

    for key, syms in matched_symbols_by_primitive.items():
        primitive, function = key.split("|", 1)
        k = classify(primitive)
        status = k.quantum_status if k else QuantumStatus.UNKNOWN
        sample = sorted(syms)[:5]
        raw = f"binary-lief-sym|{rel}|{primitive}|{function}".encode()
        out.append(CryptoFinding(
            finding_id="cf-" + hashlib.sha256(raw).hexdigest()[:16],
            source_type="binary", path=rel,
            library=libraries[0] if len(libraries) == 1 else None,
            primitive=primitive, function=function,
            algorithm_family=k.family if k else primitive,
            confidence=0.95,
            evidence=f"{fmt} binary imports/exports cryptographic symbol(s): {', '.join(sample)}"
                      + (f" (+{len(syms) - 5} more)" if len(syms) > 5 else ""),
            provenance=[EvidenceSource.BINARY],
            quantum_status=status,
            notes=[k.note] if k else ["Binary-level symbol evidence; correlate with source/dependency findings."],
            metadata={"binary_format": fmt, "size_bytes": len(data), "matched_symbols": sample, "structured_parse": True},
        ))
        matched_primitives.add(primitive)

    return out, matched_primitives


def _parse_with_lief(data: bytes, fmt: str):
    if fmt not in {"ELF", "PE", "MACHO"}:
        return None
    try:
        import lief
        lief.logging.disable()
        binary = lief.parse(bytes(data))
        return binary
    except Exception:
        return None


def scan_binaries(root: Path) -> list[CryptoFinding]:
    out: list[CryptoFinding] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        ok, fmt = _is_candidate(path)
        if not ok:
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()

        matched_primitives: set[str] = set()
        binary = _parse_with_lief(data, fmt)
        if binary is not None:
            lief_findings, matched_primitives = _lief_findings(rel, data, fmt, binary)
            out.extend(lief_findings)

        # Always run the byte/string fallback for primitives not already confirmed via
        # structured parsing — this is what catches stripped or statically linked binaries
        # (per HANDOFF item #2) where no dynamic-symbol table is available at all.
        out.extend(_heuristic_findings(rel, data, fmt, skip_primitives=matched_primitives))

    unique = {f.finding_id: f for f in out}
    return sorted(unique.values(), key=lambda f: (f.path, f.primitive))
