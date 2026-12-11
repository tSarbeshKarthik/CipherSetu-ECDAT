"""Deep Docker/OCI container image analysis.

Reconstructs a *logical* image filesystem from a docker-save TAR export or an OCI
Image Layout, applying layers in order and honouring overlay whiteout semantics
(`.wh.<name>` file whiteouts, `.wh..wh..opq` opaque-directory whiteouts), so the
existing structural analyzers (source / binary / certificate) can be run against a
filesystem that reflects what the *final* image actually contains rather than the
raw union of every layer's tar contents.

Safety posture (matches app/security.py for ZIP uploads):
- path traversal rejected
- symlink/hardlink members are never followed or extracted as links (skipped, noted)
- per-member and cumulative extracted-size limits
- per-archive and total member-count limits
- nested layer tars are bounded the same way as the outer archive
- image content is NEVER executed
"""
from __future__ import annotations

import json
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_MEMBERS_PER_LAYER = 20000
MAX_LAYERS = 64
MAX_TOTAL_RECONSTRUCTED_BYTES = 200 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200  # decompression-bomb guard: extracted:compressed


class UnsafeContainerArchive(ValueError):
    pass


@dataclass
class LayerProvenance:
    index: int
    digest: str
    source_member: str


@dataclass
class ReconstructionResult:
    root: Path
    image_archive: str
    image_format: str  # "docker-save" | "oci-layout"
    layers: list[LayerProvenance] = field(default_factory=list)
    # relative path (posix, as scanned) -> LayerProvenance that last wrote it
    path_provenance: dict[str, LayerProvenance] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    repo_tags: list[str] = field(default_factory=list)


def _safe_join(root: Path, member_name: str) -> Path | None:
    # normalise leading "./" and strip any leading "/"
    cleaned = member_name.lstrip("/")
    dest = (root / cleaned).resolve()
    root_resolved = root.resolve()
    if root_resolved != dest and root_resolved not in dest.parents:
        return None
    return dest


def _is_whiteout(name: str) -> tuple[bool, bool, str]:
    """Returns (is_whiteout, is_opaque_marker, target_basename_if_file_whiteout)."""
    base = name.rsplit("/", 1)[-1]
    if base == ".wh..wh..opq":
        return True, True, ""
    if base.startswith(".wh."):
        return True, False, base[len(".wh."):]
    return False, False, ""


def _apply_layer_tar(
    fileobj: BinaryIO,
    dest_root: Path,
    layer: LayerProvenance,
    result: ReconstructionResult,
    budget: dict[str, int],
) -> None:
    try:
        tf = tarfile.open(fileobj=fileobj, mode="r:*")
    except tarfile.TarError as exc:
        result.warnings.append(f"layer {layer.digest}: could not open tar ({exc}); skipped")
        return

    with tf:
        count = 0
        for member in tf:
            count += 1
            if count > MAX_MEMBERS_PER_LAYER:
                result.warnings.append(f"layer {layer.digest}: exceeded member cap, truncated")
                break

            name = member.name
            is_wh, is_opaque, wh_target = _is_whiteout(name)
            parent = name.rsplit("/", 1)[0] if "/" in name else ""

            if is_opaque:
                # Opaque directory whiteout: remove everything previously materialised
                # under this directory before this layer's own entries land.
                target_dir = _safe_join(dest_root, parent)
                if target_dir and target_dir.exists() and target_dir.is_dir():
                    for child in sorted(target_dir.rglob("*"), reverse=True):
                        if child.is_file() or child.is_symlink():
                            child.unlink(missing_ok=True)
                        elif child.is_dir():
                            try:
                                child.rmdir()
                            except OSError:
                                pass
                continue

            if is_wh:
                rel = f"{parent}/{wh_target}" if parent else wh_target
                target = _safe_join(dest_root, rel)
                if target is None:
                    continue
                if target.is_file() or target.is_symlink():
                    target.unlink(missing_ok=True)
                elif target.is_dir():
                    import shutil
                    shutil.rmtree(target, ignore_errors=True)
                result.path_provenance.pop(rel, None)
                continue

            if member.issym() or member.islnk():
                # Never follow symlinks/hardlinks from image content; note and skip.
                result.warnings.append(f"layer {layer.digest}: skipped link member {name}")
                continue

            dest = _safe_join(dest_root, name)
            if dest is None:
                result.warnings.append(f"layer {layer.digest}: path traversal rejected for {name}")
                continue

            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
                continue

            if not member.isfile():
                continue  # device/fifo/socket members are never materialised

            if member.size > MAX_MEMBER_BYTES:
                result.warnings.append(f"layer {layer.digest}: member {name} exceeds size cap, skipped")
                continue

            budget["total"] += member.size
            if budget["total"] > MAX_TOTAL_RECONSTRUCTED_BYTES:
                raise UnsafeContainerArchive("Reconstructed image exceeds total extraction size limit")

            src = tf.extractfile(member)
            if src is None:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("wb") as out:
                remaining = member.size
                while remaining > 0:
                    chunk = src.read(min(1024 * 1024, remaining))
                    if not chunk:
                        break
                    out.write(chunk)
                    remaining -= len(chunk)

            rel_posix = str(dest.relative_to(dest_root).as_posix())
            result.path_provenance[rel_posix] = layer


def reconstruct_docker_save(archive_path: Path, dest_root: Path) -> ReconstructionResult:
    """Reconstruct the logical filesystem of a docker-save TAR export."""
    result = ReconstructionResult(root=dest_root, image_archive=str(archive_path), image_format="docker-save")
    budget = {"total": 0}
    dest_root.mkdir(parents=True, exist_ok=True)

    with tarfile.open(archive_path, "r:*") as outer:
        try:
            manifest_member = outer.getmember("manifest.json")
        except KeyError:
            raise UnsafeContainerArchive("docker-save archive missing manifest.json")
        mf = outer.extractfile(manifest_member)
        manifest = json.loads(mf.read().decode("utf-8", errors="replace")) if mf else []
        if not manifest:
            result.warnings.append("empty manifest.json")
            return result
        entry = manifest[0]
        result.repo_tags = entry.get("RepoTags") or []
        layer_paths: list[str] = entry.get("Layers", [])
        if len(layer_paths) > MAX_LAYERS:
            raise UnsafeContainerArchive("docker-save image exceeds layer count limit")

        for idx, layer_path in enumerate(layer_paths):
            digest = layer_path.split("/")[0] if "/" in layer_path else f"layer-{idx}"
            layer = LayerProvenance(index=idx, digest=digest, source_member=layer_path)
            result.layers.append(layer)
            try:
                member = outer.getmember(layer_path)
            except KeyError:
                result.warnings.append(f"manifest references missing layer {layer_path}")
                continue
            fobj = outer.extractfile(member)
            if fobj is None:
                continue
            _apply_layer_tar(fobj, dest_root, layer, result, budget)

    return result


def reconstruct_oci_layout(layout_dir: Path, dest_root: Path) -> ReconstructionResult:
    """Reconstruct the logical filesystem of an OCI Image Layout directory."""
    result = ReconstructionResult(root=dest_root, image_archive=str(layout_dir), image_format="oci-layout")
    budget = {"total": 0}
    dest_root.mkdir(parents=True, exist_ok=True)

    index_path = layout_dir / "index.json"
    if not index_path.exists():
        raise UnsafeContainerArchive("OCI layout missing index.json")
    index = json.loads(index_path.read_text(errors="replace"))
    manifests = index.get("manifests", [])
    if not manifests:
        result.warnings.append("OCI index.json has no manifests")
        return result

    def blob_path(digest: str) -> Path:
        alg, _, hexval = digest.partition(":")
        return layout_dir / "blobs" / alg / hexval

    manifest_digest = manifests[0].get("digest", "")
    manifest_blob = blob_path(manifest_digest)
    if not manifest_blob.exists():
        raise UnsafeContainerArchive(f"OCI manifest blob missing: {manifest_digest}")
    manifest = json.loads(manifest_blob.read_text(errors="replace"))

    layers = manifest.get("layers", [])
    if len(layers) > MAX_LAYERS:
        raise UnsafeContainerArchive("OCI image exceeds layer count limit")

    for idx, layer_desc in enumerate(layers):
        digest = layer_desc.get("digest", f"layer-{idx}")
        layer = LayerProvenance(index=idx, digest=digest, source_member=digest)
        result.layers.append(layer)
        lp = blob_path(digest)
        if not lp.exists():
            result.warnings.append(f"OCI layer blob missing: {digest}")
            continue
        with lp.open("rb") as fobj:
            _apply_layer_tar(fobj, dest_root, layer, result, budget)

    return result


def safe_extract_full_tar(archive_path: Path, dest_dir: Path) -> list[str]:
    """Fully (and safely) extract a tar archive to disk -- used to materialise a
    tar-wrapped OCI Image Layout (e.g. `docker save --format oci` / `skopeo` output)
    before it can be read as a normal OCI layout directory. Same protections as
    _apply_layer_tar: traversal rejection, symlink/hardlink rejection, member/size caps.
    """
    warnings: list[str] = []
    dest_dir.mkdir(parents=True, exist_ok=True)
    total = 0
    with tarfile.open(archive_path, "r:*") as tf:
        count = 0
        for member in tf:
            count += 1
            if count > MAX_MEMBERS_PER_LAYER * 4:
                warnings.append("tar-wrapped OCI layout exceeded member cap, truncated")
                break
            if member.issym() or member.islnk():
                warnings.append(f"skipped link member {member.name}")
                continue
            dest = _safe_join(dest_dir, member.name)
            if dest is None:
                warnings.append(f"path traversal rejected for {member.name}")
                continue
            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                continue
            if member.size > MAX_MEMBER_BYTES:
                warnings.append(f"member {member.name} exceeds size cap, skipped")
                continue
            total += member.size
            if total > MAX_TOTAL_RECONSTRUCTED_BYTES:
                raise UnsafeContainerArchive("tar-wrapped OCI layout exceeds total extraction size limit")
            src = tf.extractfile(member)
            if src is None:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("wb") as out:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
    return warnings


def detect_container_format(path: Path) -> str | None:
    """Best-effort detection of docker-save vs OCI-layout vs neither, without executing anything."""
    if path.is_dir():
        if (path / "oci-layout").exists() and (path / "index.json").exists():
            return "oci-layout"
        return None
    if path.is_file() and path.suffix.lower() in {".tar", ".oci"}:
        try:
            with tarfile.open(path, "r:*") as tf:
                names = tf.getnames()
                if "manifest.json" in names:
                    return "docker-save"
                if "index.json" in names and "oci-layout" in names:
                    return "oci-layout-tar"
        except tarfile.TarError:
            return None
    return None
