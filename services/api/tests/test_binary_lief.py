import shutil
from pathlib import Path

import pytest

from app.binary import scan_binaries

SYSTEM_LIBSSL_CANDIDATES = [
    Path("/usr/lib/x86_64-linux-gnu/libssl.so.3"),
    Path("/usr/lib/libssl.so.3"),
    Path("/lib/x86_64-linux-gnu/libssl.so.3"),
]


def _find_system_libssl() -> Path | None:
    for candidate in SYSTEM_LIBSSL_CANDIDATES:
        if candidate.exists():
            return candidate
    return None


def test_lief_resolves_real_dynamic_symbols_and_library(tmp_path: Path):
    libssl = _find_system_libssl()
    if libssl is None:
        pytest.skip("no system libssl.so available to exercise the LIEF path")
    shutil.copy(libssl, tmp_path / "libssl.so.3")

    findings = scan_binaries(tmp_path)
    structured = [f for f in findings if f.metadata.get("structured_parse") is True]
    assert structured, "expected at least one structured (LIEF) finding for a real ELF shared object"

    lib_finding = next(f for f in structured if f.primitive == "CRYPTO-LIBRARY")
    assert lib_finding.library == "OpenSSL"
    assert lib_finding.metadata["imported_library"].startswith("libcrypto")
    assert lib_finding.confidence >= 0.9

    primitives = {f.primitive for f in structured}
    # libssl imports SHA-2 family symbols from libcrypto at the dynamic-symbol level.
    assert "SHA-256" in primitives


def test_truncated_fake_elf_falls_back_to_heuristic(tmp_path: Path):
    # Not a real, parseable ELF (too short / malformed section headers) — LIEF must fail
    # to parse it and the scanner must fall back to byte/string evidence rather than
    # crashing or silently reporting nothing.
    p = tmp_path / "service.bin"
    p.write_bytes(b"\x7fELF" + b"X" * 32 + b"EVP_PKEY_RSA" + b"Y" * 10 + b"EVP_sha256")
    findings = scan_binaries(tmp_path)
    assert all(f.metadata.get("structured_parse") is False for f in findings)
    primitives = {f.primitive for f in findings}
    assert "RSA" in primitives
    assert "SHA-256" in primitives
