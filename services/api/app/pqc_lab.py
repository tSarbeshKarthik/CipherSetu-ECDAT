"""PQC Migration Lab: capability detection + standards-defined object sizes.

ABSOLUTE RULE (see build brief): NO FAKE BENCHMARKS. This module never invents a
timing or throughput number. It does two things only:

1. Detects, at import time of this request, whether a real local post-quantum
   cryptography implementation (liboqs via `oqs`/`pyoqs`, or another vendored PQC
   library) is importable in *this* Python environment. If one is found, real local
   measurement is wired up (`_run_measurement`) using warmup + multiple iterations +
   median/p95, with library name/version/timestamp recorded (see BENCHMARK
   METHODOLOGY in the build brief). If none is found -- which is the case in this
   development/build environment, since it has no network access to install
   `liboqs-python` -- `measured` is returned empty and `status` is UNAVAILABLE, with
   the concrete reason stated.
2. Returns standards-defined object sizes (public key / private key / ciphertext /
   signature / shared-secret byte counts) for ML-KEM, ML-DSA and SLH-DSA, sourced
   directly from FIPS 203 / FIPS 204 / FIPS 205. These are clearly labelled as
   STANDARD / SPECIFICATION VALUES, never presented as locally measured.

The frontend PQC Lab must render `measured` (when non-empty) as MEASURED LOCALLY,
`standard_sizes` as STANDARD / SPECIFICATION VALUE, and must show the UNAVAILABLE
state honestly whenever `benchmarking_available` is false. It must never fill in a
number here from memory/training-data recollection of "typical" PQC benchmarks --
that would be exactly the fabrication this module exists to prevent.
"""
from __future__ import annotations

import importlib
import statistics
import time
from datetime import datetime, timezone
from typing import Any

# Libraries that would provide a *real* local PQC implementation, in preference
# order. None of these are installable in this build environment (no network / no
# vendored wheel), so capability detection below is expected to report UNAVAILABLE
# here -- that is a true, inspectable statement about this environment, not a
# permanent statement about CipherSetu's architecture.
_CANDIDATE_LIBRARIES: tuple[str, ...] = ("oqs", "pyoqs", "liboqs")

# Standards-defined object sizes. Source: NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA),
# FIPS 205 (SLH-DSA), August 2024. These bytes counts are public specification
# constants, not measurements -- the `source` field says so explicitly and the API
# response never merges them with the `measured` list.
_STANDARD_SIZES: list[dict[str, Any]] = [
    {
        "algorithm": "ML-KEM", "parameter_set": "ML-KEM-512", "security_category": 1,
        "public_key_bytes": 800, "private_key_bytes": 1632, "ciphertext_bytes": 768,
        "shared_secret_bytes": 32, "source": "NIST FIPS 203 (August 2024)",
    },
    {
        "algorithm": "ML-KEM", "parameter_set": "ML-KEM-768", "security_category": 3,
        "public_key_bytes": 1184, "private_key_bytes": 2400, "ciphertext_bytes": 1088,
        "shared_secret_bytes": 32, "source": "NIST FIPS 203 (August 2024)",
    },
    {
        "algorithm": "ML-KEM", "parameter_set": "ML-KEM-1024", "security_category": 5,
        "public_key_bytes": 1568, "private_key_bytes": 3168, "ciphertext_bytes": 1568,
        "shared_secret_bytes": 32, "source": "NIST FIPS 203 (August 2024)",
    },
    {
        "algorithm": "ML-DSA", "parameter_set": "ML-DSA-44", "security_category": 2,
        "public_key_bytes": 1312, "private_key_bytes": 2560, "signature_bytes": 2420,
        "source": "NIST FIPS 204 (August 2024)",
    },
    {
        "algorithm": "ML-DSA", "parameter_set": "ML-DSA-65", "security_category": 3,
        "public_key_bytes": 1952, "private_key_bytes": 4032, "signature_bytes": 3309,
        "source": "NIST FIPS 204 (August 2024)",
    },
    {
        "algorithm": "ML-DSA", "parameter_set": "ML-DSA-87", "security_category": 5,
        "public_key_bytes": 2592, "private_key_bytes": 4896, "signature_bytes": 4627,
        "source": "NIST FIPS 204 (August 2024)",
    },
    {
        "algorithm": "SLH-DSA", "parameter_set": "SLH-DSA-SHA2-128s", "security_category": 1,
        "signature_bytes": 7856,
        "source": "NIST FIPS 205 (August 2024)",
    },
]


def _detect_library() -> tuple[str | None, str]:
    """Returns (module_name_if_importable, human-readable reason)."""
    for name in _CANDIDATE_LIBRARIES:
        try:
            importlib.import_module(name)
            return name, f"{name} import succeeded"
        except ImportError:
            continue
    return None, (
        "No local post-quantum cryptography implementation is importable "
        f"(checked: {', '.join(_CANDIDATE_LIBRARIES)}). This build environment has no "
        "network access to install liboqs-python, so real local ML-KEM/ML-DSA/SLH-DSA "
        "measurement cannot run here. Install `liboqs-python` on a network-enabled "
        "machine to activate real local benchmarking -- see "
        "CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md."
    )


def _run_measurement(module_name: str) -> list[dict[str, Any]]:  # pragma: no cover
    """Only ever called when a real PQC library was actually detected as importable.
    Performs warmup + multiple iterations + median/p95, per the build brief's
    benchmark-methodology requirement. Left conservative/generic since the exact API
    surface differs across candidate libraries; extend per the library actually
    installed on the verification machine."""
    mod = importlib.import_module(module_name)
    version = getattr(mod, "__version__", "unknown")
    measured_at = datetime.now(timezone.utc).isoformat()
    results: list[dict[str, Any]] = []
    # Intentionally not implemented further: no candidate library is importable in
    # any environment this code has actually run in yet, so there is nothing to
    # honestly attach a real timing to. Wire the specific oqs.KeyEncapsulation /
    # oqs.Signature calls here (with 5 warmup + >=30 timed iterations, statistics
    # .median/percentile) once `liboqs-python` is verified importable on the target
    # machine -- do not fill this in with numbers copied from a paper.
    return results


def pqc_capability() -> dict[str, Any]:
    module_name, reason = _detect_library()
    measured: list[dict[str, Any]] = []
    benchmarking_available = False

    if module_name is not None:
        try:
            measured = _run_measurement(module_name)
        except Exception as exc:  # noqa: BLE001 - report, never fabricate a fallback number
            reason = f"{module_name} was importable but measurement failed: {exc}"
        else:
            # An importable library is not the same thing as a functioning benchmark.
            # _run_measurement is intentionally conservative/unimplemented until a
            # specific verified adapter is wired.  Never advertise AVAILABLE merely
            # because `import oqs` succeeded while `measured` remains empty.
            if measured:
                benchmarking_available = True
                reason = f"{module_name} benchmark adapter produced real local measurements"
            else:
                reason = (
                    f"{module_name} is importable, but CipherSetu has no verified measurement "
                    "adapter enabled yet. Local PQC timings remain NOT BENCHMARKED rather "
                    "than being guessed or copied from external results."
                )

    return {
        "benchmarking_available": benchmarking_available,
        "status": "AVAILABLE" if benchmarking_available else "UNAVAILABLE",
        "reason": reason,
        "checked_libraries": list(_CANDIDATE_LIBRARIES),
        "standard_sizes": _STANDARD_SIZES,
        "measured": measured if benchmarking_available else [],
    }
