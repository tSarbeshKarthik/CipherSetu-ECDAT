from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import pytest

from app.container_image import (
    UnsafeContainerArchive,
    detect_container_format,
    reconstruct_docker_save,
    reconstruct_oci_layout,
)
from app.container_scan import scan_container_archives


def _add_text(tf: tarfile.TarFile, name: str, content: str) -> None:
    data = content.encode()
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))


def _add_bytes(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))


def _make_layer_tar(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, content in files.items():
            _add_text(tf, name, content)
    return buf.getvalue()


JAVA_AES_SOURCE = (
    "import javax.crypto.Cipher;\n"
    "public class App {\n"
    "  void run() throws Exception {\n"
    "    Cipher c = Cipher.getInstance(\"AES/GCM/NoPadding\");\n"
    "  }\n"
    "}\n"
)


def _write_docker_save(path: Path, layers: list[dict[str, str]]) -> None:
    with tarfile.open(path, "w") as outer:
        layer_paths = []
        for i, files in enumerate(layers):
            digest = f"layer{i}sha256deadbeef"
            layer_tar_name = f"{digest}/layer.tar"
            layer_bytes = _make_layer_tar(files)
            _add_bytes(outer, layer_tar_name, layer_bytes)
            layer_paths.append(layer_tar_name)
        manifest = [{
            "Config": "config.json",
            "RepoTags": ["ciphersetu-test:latest"],
            "Layers": layer_paths,
        }]
        _add_text(outer, "manifest.json", json.dumps(manifest))
        _add_text(outer, "config.json", json.dumps({"config": {}}))


def test_detect_docker_save(tmp_path):
    archive = tmp_path / "image.tar"
    _write_docker_save(archive, [{"app/App.java": JAVA_AES_SOURCE}])
    assert detect_container_format(archive) == "docker-save"


def test_reconstruct_docker_save_reuses_source_analyzer(tmp_path):
    archive = tmp_path / "image.tar"
    _write_docker_save(archive, [
        {"app/App.java": JAVA_AES_SOURCE, "var/lib/dpkg/status": "Package: libssl3\nVersion: 3.0.2-0ubuntu1\n\n"},
    ])
    root = tmp_path / "root"
    root.mkdir()
    (root / "image.tar").write_bytes(archive.read_bytes())

    findings = scan_container_archives(root)
    source_type_findings = [f for f in findings if f.source_type == "container"]
    assert source_type_findings, "expected container-provenance findings"

    aes_findings = [f for f in source_type_findings if f.primitive == "AES"]
    assert aes_findings, "expected the real Tree-sitter source analyzer to detect AES inside the reconstructed image"
    aes = aes_findings[0]
    assert aes.metadata["container"]["detected_via"] == "source"
    assert aes.metadata["container"]["layer_digest"] is not None
    assert "::" in aes.path  # image_archive::path_in_image provenance

    pkg_findings = [f for f in source_type_findings if f.primitive == "CRYPTO-LIBRARY"]
    assert any(f.library == "libssl3" for f in pkg_findings), "expected real dpkg package metadata parsing"


def test_whiteout_removes_file_from_lower_layer(tmp_path):
    archive = tmp_path / "image.tar"
    _write_docker_save(archive, [
        {"secret.txt": "should be removed"},
        {".wh.secret.txt": ""},
    ])
    fs_root = tmp_path / "fs"
    result = reconstruct_docker_save(archive, fs_root)
    assert not (fs_root / "secret.txt").exists()
    assert "secret.txt" not in result.path_provenance


def test_opaque_whiteout_clears_directory(tmp_path):
    archive = tmp_path / "image.tar"
    _write_docker_save(archive, [
        {"conf/a.txt": "old-a", "conf/b.txt": "old-b"},
        {"conf/.wh..wh..opq": "", "conf/c.txt": "new-c"},
    ])
    fs_root = tmp_path / "fs"
    reconstruct_docker_save(archive, fs_root)
    assert not (fs_root / "conf" / "a.txt").exists()
    assert not (fs_root / "conf" / "b.txt").exists()
    assert (fs_root / "conf" / "c.txt").read_text() == "new-c"


def test_path_traversal_in_layer_is_rejected_not_extracted(tmp_path):
    archive = tmp_path / "image.tar"
    with tarfile.open(archive, "w") as outer:
        evil_layer = io.BytesIO()
        with tarfile.open(fileobj=evil_layer, mode="w") as layer_tf:
            _add_text(layer_tf, "../../../etc/passwd", "evil")
        _add_bytes(outer, "layer0/layer.tar", evil_layer.getvalue())
        _add_text(outer, "manifest.json", json.dumps([{"Config": "c", "RepoTags": [], "Layers": ["layer0/layer.tar"]}]))
    fs_root = tmp_path / "fs"
    result = reconstruct_docker_save(archive, fs_root)
    # nothing should have escaped fs_root
    assert not (tmp_path / "etc").exists()
    assert any("traversal" in w for w in result.warnings)


def test_symlink_member_is_skipped_not_followed(tmp_path):
    archive = tmp_path / "image.tar"
    with tarfile.open(archive, "w") as outer:
        evil_layer = io.BytesIO()
        with tarfile.open(fileobj=evil_layer, mode="w") as layer_tf:
            info = tarfile.TarInfo(name="evil-link")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            layer_tf.addfile(info)
        _add_bytes(outer, "layer0/layer.tar", evil_layer.getvalue())
        _add_text(outer, "manifest.json", json.dumps([{"Config": "c", "RepoTags": [], "Layers": ["layer0/layer.tar"]}]))
    fs_root = tmp_path / "fs"
    result = reconstruct_docker_save(archive, fs_root)
    assert not (fs_root / "evil-link").exists()
    assert any("link" in w for w in result.warnings)


def test_oversized_member_is_skipped(tmp_path, monkeypatch):
    import app.container_image as ci
    monkeypatch.setattr(ci, "MAX_MEMBER_BYTES", 10)
    archive = tmp_path / "image.tar"
    _write_docker_save(archive, [{"big.bin": "x" * 1000}])
    fs_root = tmp_path / "fs"
    result = reconstruct_docker_save(archive, fs_root)
    assert not (fs_root / "big.bin").exists()
    assert any("exceeds size cap" in w for w in result.warnings)


def test_missing_manifest_raises_unsafe_container_archive(tmp_path):
    archive = tmp_path / "image.tar"
    with tarfile.open(archive, "w") as outer:
        _add_text(outer, "readme.txt", "not a docker-save image")
    fs_root = tmp_path / "fs"
    with pytest.raises(UnsafeContainerArchive):
        reconstruct_docker_save(archive, fs_root)


def test_oci_layout_reconstruction(tmp_path):
    layout = tmp_path / "oci"
    layout.mkdir()
    (layout / "oci-layout").write_text(json.dumps({"imageLayoutVersion": "1.0.0"}))
    blobs_dir = layout / "blobs" / "sha256"
    blobs_dir.mkdir(parents=True)

    layer_bytes = _make_layer_tar({"app/main.py": "from cryptography.hazmat.primitives.ciphers import Cipher\n"})
    import hashlib
    layer_digest = hashlib.sha256(layer_bytes).hexdigest()
    (blobs_dir / layer_digest).write_bytes(layer_bytes)

    config = json.dumps({"config": {}}).encode()
    config_digest = hashlib.sha256(config).hexdigest()
    (blobs_dir / config_digest).write_bytes(config)

    manifest = {
        "schemaVersion": 2,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": f"sha256:{config_digest}", "size": len(config)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": f"sha256:{layer_digest}", "size": len(layer_bytes)}],
    }
    manifest_bytes = json.dumps(manifest).encode()
    manifest_digest = hashlib.sha256(manifest_bytes).hexdigest()
    (blobs_dir / manifest_digest).write_bytes(manifest_bytes)

    (layout / "index.json").write_text(json.dumps({
        "schemaVersion": 2,
        "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": f"sha256:{manifest_digest}", "size": len(manifest_bytes)}],
    }))

    fs_root = tmp_path / "fs"
    result = reconstruct_oci_layout(layout, fs_root)
    assert (fs_root / "app" / "main.py").exists()
    assert len(result.layers) == 1
    assert result.layers[0].digest == f"sha256:{layer_digest}"


def test_legacy_non_image_tar_still_uses_text_hint_fallback(tmp_path):
    root = tmp_path
    archive = root / "plain.tar"
    with tarfile.open(archive, "w") as tf:
        _add_text(tf, "var/lib/dpkg/status", "Package: libssl3\nVersion: 3.0.2\n\n")
    findings = scan_container_archives(root)
    assert findings
    assert findings[0].metadata.get("detection_mode") == "text-hint-fallback"
