from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from .models import CryptoFinding, EvidenceSource, QuantumStatus

CRYPTO_PACKAGES = {
    "cryptography": ("cryptography", "general crypto library"),
    "pycryptodome": ("PyCryptodome", "general crypto library"),
    "pycrypto": ("PyCrypto", "legacy crypto library"),
    "openssl": ("OpenSSL", "TLS / crypto library"),
    "libssl": ("OpenSSL", "TLS / crypto library"),
    "bouncycastle": ("BouncyCastle", "Java crypto provider"),
    "bcprov": ("BouncyCastle", "Java crypto provider"),
    "jsonwebtoken": ("jsonwebtoken", "JWT / signatures"),
    "jose": ("JOSE", "JWT / JWS / JWE"),
    "libsodium": ("libsodium", "modern crypto library"),
    "sodium": ("libsodium", "modern crypto library"),
}


def _finding(path: str, package: str, version: str | None, evidence: str) -> CryptoFinding:
    raw = f"dep|{path}|{package}|{version}|{evidence}".encode()
    return CryptoFinding(
        finding_id="cf-" + hashlib.sha256(raw).hexdigest()[:16],
        source_type="dependency",
        path=path,
        library=package,
        primitive="CRYPTO-LIBRARY",
        function="dependency",
        algorithm_family=package,
        version=version,
        confidence=0.94,
        evidence=evidence[:500],
        provenance=[EvidenceSource.DEPENDENCY],
        quantum_status=QuantumStatus.UNKNOWN,
        notes=["Cryptographic dependency requires deeper primitive-level correlation."],
        metadata={"package": package, "version": version or "unknown"},
    )


def _match_package(name: str) -> bool:
    n = name.lower()
    return any(token in n for token in CRYPTO_PACKAGES)


def scan_dependencies(root: Path) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        name = path.name.lower()
        rel = path.relative_to(root).as_posix()
        try:
            if name in {"requirements.txt", "requirements-dev.txt"}:
                for raw in path.read_text(errors="replace").splitlines():
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    pkg = re.split(r"[<>=!~\[]", line, maxsplit=1)[0].strip()
                    ver_match = re.search(r"==\s*([^;\s]+)", line)
                    ver = ver_match.group(1) if ver_match else None
                    if _match_package(pkg):
                        findings.append(_finding(rel, pkg, ver, line))
            elif name in {"package-lock.json", "npm-shrinkwrap.json"}:
                data = json.loads(path.read_text(errors="replace"))
                packages = data.get("packages", {})
                for key, meta in packages.items():
                    pkg = key.split("node_modules/")[-1] if "node_modules/" in key else key
                    if pkg and _match_package(pkg):
                        findings.append(_finding(rel, pkg, str(meta.get("version") or "unknown"), f"{pkg}@{meta.get('version','unknown')}"))
            elif name == "package.json":
                data = json.loads(path.read_text(errors="replace"))
                for section in ("dependencies", "devDependencies", "optionalDependencies"):
                    for pkg, ver in (data.get(section) or {}).items():
                        if _match_package(pkg):
                            findings.append(_finding(rel, pkg, str(ver), f"{section}:{pkg}@{ver}"))
            elif name in {"pom.xml", "build.gradle", "build.gradle.kts"}:
                text = path.read_text(errors="replace")
                for token in CRYPTO_PACKAGES:
                    if token in text.lower():
                        findings.append(_finding(rel, token, None, f"crypto dependency token '{token}' present"))
            elif name == "go.mod":
                for line in path.read_text(errors="replace").splitlines():
                    l = line.strip()
                    if any(token in l.lower() for token in ("crypto", "tls", "x/crypto")):
                        parts = l.split()
                        if parts:
                            findings.append(_finding(rel, parts[0], parts[1] if len(parts)>1 else None, l))
        except (OSError, ValueError, json.JSONDecodeError):
            continue

    # de-duplicate
    unique = {f.finding_id: f for f in findings}
    return sorted(unique.values(), key=lambda f: (f.path, f.library or "", f.version or ""))
