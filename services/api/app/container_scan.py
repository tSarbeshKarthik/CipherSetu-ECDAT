from __future__ import annotations

import hashlib
import io
import re
import tarfile
import tempfile
from pathlib import Path

from .binary import scan_binaries
from .certificates import scan_certificates
from .container_image import (
    MAX_LAYERS,
    ReconstructionResult,
    UnsafeContainerArchive,
    detect_container_format,
    reconstruct_docker_save,
    reconstruct_oci_layout,
    safe_extract_full_tar,
)
from .models import CryptoFinding, EvidenceSource, QuantumStatus
from .scanner import scan_source_tree

PACKAGE_HINTS = {
    "openssl": "OpenSSL",
    "libssl": "OpenSSL",
    "libcrypto": "OpenSSL",
    "gnutls": "GnuTLS",
    "libgcrypt": "libgcrypt",
    "libsodium": "libsodium",
}
MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_MEMBERS = 20000

_DPKG_PACKAGE_RE = re.compile(r"^Package:\s*(\S+)", re.MULTILINE)
_DPKG_VERSION_RE = re.compile(r"^Version:\s*(\S+)", re.MULTILINE)
_CRYPTO_PACKAGE_TOKENS = ("ssl", "crypto", "gnutls", "gcrypt", "sodium", "tls")


# ---------------------------------------------------------------------------
# Legacy text-hint fallback (preserved for tars that are NOT a recognised
# docker-save or OCI-layout image, e.g. arbitrary/synthetic .tar fixtures).
# ---------------------------------------------------------------------------

def _hint_finding(path: str, library: str, evidence: str, layer: str | None = None) -> CryptoFinding:
    raw = f"container|{path}|{library}|{layer}|{evidence}".encode()
    return CryptoFinding(
        finding_id="cf-" + hashlib.sha256(raw).hexdigest()[:16],
        source_type="container",
        path=path,
        library=library,
        primitive="CRYPTO-LIBRARY",
        function="container dependency",
        confidence=0.88,
        evidence=evidence[:500],
        provenance=[EvidenceSource.CONTAINER],
        quantum_status=QuantumStatus.UNKNOWN,
        notes=["Container package/library evidence (text-hint fallback); correlate with primitive-level findings."],
        metadata={"layer": layer or "unknown", "detection_mode": "text-hint-fallback"},
    )


def _scan_text(path: str, text: str, layer: str | None) -> list[CryptoFinding]:
    out: list[CryptoFinding] = []
    lower = text.lower()
    for token, lib in PACKAGE_HINTS.items():
        if token in lower:
            lines = [ln.strip() for ln in text.splitlines() if token in ln.lower()][:3]
            evidence = lines[0] if lines else f"{token} referenced"
            out.append(_hint_finding(path, lib, evidence, layer))
    return out


def _scan_container_text_hints(path: Path, root: Path) -> list[CryptoFinding]:
    out: list[CryptoFinding] = []
    try:
        with tarfile.open(path, "r:*") as tf:
            count = 0
            relroot = path.relative_to(root).as_posix()
            for member in tf:
                count += 1
                if count > MAX_MEMBERS:
                    break
                if not member.isfile() or member.size > MAX_MEMBER_BYTES:
                    continue
                name = member.name.lower()
                if not any(k in name for k in ("dpkg/status", "apk/installed", "manifest.json", "index.json", "layer.tar", "ssl", "crypto")):
                    continue
                f = tf.extractfile(member)
                if f is None:
                    continue
                data = f.read(MAX_MEMBER_BYTES)
                if member.name.endswith("layer.tar"):
                    try:
                        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as layer_tf:
                            inner_count = 0
                            for inner in layer_tf:
                                inner_count += 1
                                if inner_count > 5000:
                                    break
                                if not inner.isfile() or inner.size > MAX_MEMBER_BYTES:
                                    continue
                                iname = inner.name.lower()
                                if any(k in iname for k in ("dpkg/status", "apk/installed", "ssl", "crypto")):
                                    ff = layer_tf.extractfile(inner)
                                    if ff:
                                        text = ff.read(MAX_MEMBER_BYTES).decode("utf-8", errors="replace")
                                        out.extend(_scan_text(f"{relroot}:{inner.name}", text, member.name))
                    except tarfile.TarError:
                        pass
                else:
                    text = data.decode("utf-8", errors="replace")
                    out.extend(_scan_text(f"{relroot}:{member.name}", text, member.name))
    except (tarfile.TarError, OSError):
        pass
    return out


# ---------------------------------------------------------------------------
# Deep engine: reconstruct the logical image filesystem, then reuse the
# existing source/binary/certificate analyzers against it with full provenance.
# ---------------------------------------------------------------------------

def _package_evidence_findings(fs_root: Path, image_archive: str, result: ReconstructionResult) -> list[CryptoFinding]:
    """Parse dpkg/APK package databases (never executed) for crypto-relevant packages."""
    out: list[CryptoFinding] = []

    dpkg_status = fs_root / "var" / "lib" / "dpkg" / "status"
    if dpkg_status.is_file():
        try:
            text = dpkg_status.read_text(errors="replace")
        except OSError:
            text = ""
        for block in text.split("\n\n"):
            pkg_match = _DPKG_PACKAGE_RE.search(block)
            if not pkg_match:
                continue
            name = pkg_match.group(1)
            if not any(tok in name.lower() for tok in _CRYPTO_PACKAGE_TOKENS):
                continue
            ver_match = _DPKG_VERSION_RE.search(block)
            version = ver_match.group(1) if ver_match else None
            rel = "var/lib/dpkg/status"
            layer = result.path_provenance.get(rel)
            raw = f"container-pkg|dpkg|{name}|{version}|{image_archive}".encode()
            out.append(CryptoFinding(
                finding_id="cf-" + hashlib.sha256(raw).hexdigest()[:16],
                source_type="container",
                path=f"{image_archive}::{rel}",
                library=name,
                version=version,
                primitive="CRYPTO-LIBRARY",
                function="container dependency",
                confidence=0.9,
                evidence=f"dpkg package metadata: {name} {version or 'unknown'}",
                provenance=[EvidenceSource.CONTAINER],
                quantum_status=QuantumStatus.UNKNOWN,
                notes=["Installed-package evidence from dpkg status database (parsed, not executed)."],
                metadata={
                    "detection_mode": "package-metadata",
                    "package_manager": "dpkg",
                    "container": {
                        "image_archive": image_archive,
                        "image_format": result.image_format,
                        "layer_digest": layer.digest if layer else None,
                        "layer_index": layer.index if layer else None,
                    },
                },
            ))

    apk_installed = fs_root / "lib" / "apk" / "db" / "installed"
    if not apk_installed.is_file():
        apk_installed = fs_root / "var" / "lib" / "apk" / "db" / "installed"
    if apk_installed.is_file():
        try:
            text = apk_installed.read_text(errors="replace")
        except OSError:
            text = ""
        name = None
        version = None
        for line in text.splitlines():
            if line.startswith("P:"):
                name = line[2:].strip()
            elif line.startswith("V:"):
                version = line[2:].strip()
            elif line == "" and name:
                if any(tok in name.lower() for tok in _CRYPTO_PACKAGE_TOKENS):
                    rel = str(apk_installed.relative_to(fs_root).as_posix())
                    layer = result.path_provenance.get(rel)
                    raw = f"container-pkg|apk|{name}|{version}|{image_archive}".encode()
                    out.append(CryptoFinding(
                        finding_id="cf-" + hashlib.sha256(raw).hexdigest()[:16],
                        source_type="container",
                        path=f"{image_archive}::{rel}",
                        library=name,
                        version=version,
                        primitive="CRYPTO-LIBRARY",
                        function="container dependency",
                        confidence=0.9,
                        evidence=f"apk package metadata: {name} {version or 'unknown'}",
                        provenance=[EvidenceSource.CONTAINER],
                        quantum_status=QuantumStatus.UNKNOWN,
                        notes=["Installed-package evidence from APK database (parsed, not executed)."],
                        metadata={
                            "detection_mode": "package-metadata",
                            "package_manager": "apk",
                            "container": {
                                "image_archive": image_archive,
                                "image_format": result.image_format,
                                "layer_digest": layer.digest if layer else None,
                                "layer_index": layer.index if layer else None,
                            },
                        },
                    ))
                name = None
                version = None
    return out


def _reuse_parsers(fs_root: Path, image_archive: str, result: ReconstructionResult) -> list[CryptoFinding]:
    """Run the real source/binary/certificate analyzers against the reconstructed
    logical image filesystem, then relabel + annotate findings with full container
    provenance (image -> layer digest -> path -> parser -> evidence) while retaining
    everything the underlying parser determined (primitive, function, confidence, ...).
    """
    out: list[CryptoFinding] = []
    source_findings, _considered, _scanned = scan_source_tree(fs_root)
    binary_findings = scan_binaries(fs_root)
    cert_findings = scan_certificates(fs_root)

    for original_source_type, findings in (
        ("source", source_findings),
        ("binary", binary_findings),
        ("certificate", cert_findings),
    ):
        for f in findings:
            layer = result.path_provenance.get(f.path)
            raw = f"container-reuse|{image_archive}|{f.path}|{f.primitive}|{f.evidence}".encode()
            new_metadata = dict(f.metadata or {})
            new_metadata["container"] = {
                "image_archive": image_archive,
                "image_format": result.image_format,
                "layer_digest": layer.digest if layer else None,
                "layer_index": layer.index if layer else None,
                "detected_via": original_source_type,
                "path_in_image": f.path,
            }
            out.append(f.model_copy(update={
                "finding_id": "cf-" + hashlib.sha256(raw).hexdigest()[:16],
                "source_type": "container",
                "path": f"{image_archive}::{f.path}",
                "provenance": list(dict.fromkeys([*f.provenance, EvidenceSource.CONTAINER])),
                "metadata": new_metadata,
            }))
    return out


def _scan_deep_image(path: Path, root: Path, image_format: str, tmp_parent: Path) -> tuple[list[CryptoFinding], list[str]]:
    image_archive = path.relative_to(root).as_posix()
    fs_root = Path(tempfile.mkdtemp(prefix="cs_image_", dir=tmp_parent))
    warnings: list[str] = []
    try:
        if image_format == "docker-save":
            result = reconstruct_docker_save(path, fs_root)
        elif image_format == "oci-layout-tar":
            extract_dir = Path(tempfile.mkdtemp(prefix="cs_oci_raw_", dir=tmp_parent))
            warnings.extend(safe_extract_full_tar(path, extract_dir))
            result = reconstruct_oci_layout(extract_dir, fs_root)
        else:
            raise UnsafeContainerArchive(f"unsupported image format: {image_format}")
    except UnsafeContainerArchive as exc:
        return [], [f"{image_archive}: {exc}"]

    warnings.extend(result.warnings)
    findings = _reuse_parsers(fs_root, image_archive, result)
    findings.extend(_package_evidence_findings(fs_root, image_archive, result))
    return findings, warnings


def scan_container_archives(root: Path) -> list[CryptoFinding]:
    out: list[CryptoFinding] = []
    with tempfile.TemporaryDirectory(prefix="cs_containers_") as tmp_parent_str:
        tmp_parent = Path(tmp_parent_str)
        candidates: list[tuple[Path, str]] = []
        for path in root.rglob("*"):
            if path.is_file() and path.suffix.lower() in {".tar", ".oci"}:
                fmt = detect_container_format(path)
                candidates.append((path, fmt or "legacy"))
            elif path.is_dir() and (path / "oci-layout").exists():
                candidates.append((path, "oci-layout"))

        for path, fmt in candidates:
            if fmt in ("docker-save", "oci-layout-tar"):
                try:
                    findings, warnings = _scan_deep_image(path, root, fmt, tmp_parent)
                except UnsafeContainerArchive as exc:
                    findings, warnings = [], [str(exc)]
                out.extend(findings)
                # Warnings are intentionally not raised as findings; they surface via
                # capability/scan warnings in the orchestrator layer (see HANDOFF gap
                # notes) -- kept as a code comment here pending full warning plumbing.
            elif fmt == "oci-layout" and path.is_dir():
                fs_root = Path(tempfile.mkdtemp(prefix="cs_image_", dir=tmp_parent))
                try:
                    result = reconstruct_oci_layout(path, fs_root)
                    findings = _reuse_parsers(fs_root, path.relative_to(root).as_posix(), result)
                    findings.extend(_package_evidence_findings(fs_root, path.relative_to(root).as_posix(), result))
                    out.extend(findings)
                except UnsafeContainerArchive:
                    continue
            else:
                out.extend(_scan_container_text_hints(path, root))

    unique = {f.finding_id: f for f in out}
    return sorted(unique.values(), key=lambda f: (f.path, f.library or ""))
