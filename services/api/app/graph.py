"""Cross-layer cryptographic asset graph.

Two layers are kept explicitly distinct, per the "raw evidence vs. correlated
logical asset" requirement:
  - RAW EVIDENCE nodes/edges: one node per (path, primitive/function/mode/key_size)
    combination actually observed, one edge per finding_id linking its container
    (file/binary/certificate/image path) to that raw evidence node. Nothing here is
    ever merged away, so no evidence is destroyed when correlation also runs.
  - CORRELATED LOGICAL ASSET nodes: created only when a conservative correlation
    rule actually matches (see _correlate below), each carrying the supporting
    finding_ids, the rule name, and a confidence, so "why do you believe these
    findings are the same asset?" has a concrete, inspectable answer.

Node types: application, source, dependency, binary, certificate, container-image,
image-layer, library, cryptographic-asset (raw evidence), correlated-asset (logical).
"""
from __future__ import annotations

from collections import defaultdict

from .models import CryptoFinding


def _raw_evidence_key(f: CryptoFinding) -> str:
    return f"crypto:{f.primitive}:{f.function}:{f.mode or ''}:{f.key_size or ''}"


def _container_path_parts(f: CryptoFinding) -> tuple[str, str] | None:
    """For a container-sourced finding, path is "image_archive::path_in_image"."""
    if f.source_type != "container" or "::" not in f.path:
        return None
    image_archive, path_in_image = f.path.split("::", 1)
    return image_archive, path_in_image


def _correlate(findings: list[CryptoFinding]) -> list[dict]:
    """Conservative correlation: only correlate findings that share BOTH an
    attributed library/provider AND the same primitive -- i.e. the specific rule
    from item 8 ("binary imports libcrypto + LIEF sees EVP_aes_256_gcm -> OpenSSL/
    AES-GCM"; "source imports cryptography + manifest has cryptography + call site
    performs RSA signing -> cryptography/RSA/signature"). Findings that merely
    happen to share a primitive name (e.g. two unrelated AES usages) are NOT
    correlated -- that was explicitly the anti-pattern to avoid.
    """
    groups: dict[tuple[str, str, str], list[CryptoFinding]] = defaultdict(list)
    for f in findings:
        if not f.library:
            continue
        groups[(f.library, f.primitive, f.function)].append(f)

    correlated: list[dict] = []
    for (library, primitive, function), members in groups.items():
        if len(members) < 2:
            continue  # correlation requires at least two independent pieces of evidence
        source_types = {m.source_type for m in members}
        if len(source_types) < 2:
            continue  # require cross-layer evidence (e.g. source+binary, or source+dependency), not duplicates within one layer
        rule = f"shared library attribution '{library}' + matching primitive '{primitive}' across evidence layers {sorted(source_types)}"
        correlated.append({
            "id": f"correlated:{library}:{primitive}:{function}",
            "label": f"{library} / {primitive} ({function})",
            "type": "correlated-asset",
            "library": library,
            "primitive": primitive,
            "function": function,
            "supporting_finding_ids": [m.finding_id for m in members],
            "correlation_rule": rule,
            "confidence": round(min(m.confidence for m in members), 2),
        })
    return correlated


def build_graph(findings: list[CryptoFinding], application_name: str) -> dict:
    nodes: list[dict] = [{"id": "app", "label": application_name, "type": "application"}]
    edges: list[dict] = []
    node_ids = {"app"}

    def _ensure_node(node_id: str, node: dict) -> None:
        if node_id not in node_ids:
            nodes.append(node)
            node_ids.add(node_id)

    for f in findings:
        container_id = "app"
        container_parts = _container_path_parts(f)

        if container_parts is not None:
            image_archive, path_in_image = container_parts
            image_id = f"image:{image_archive}"
            layer_digest = (f.metadata or {}).get("container", {}).get("layer_digest")
            _ensure_node(image_id, {"id": image_id, "label": image_archive, "type": "container-image"})
            edges.append({"source": "app", "target": image_id, "relationship": "packages"})

            layer_parent = image_id
            if layer_digest:
                layer_id = f"layer:{image_archive}:{layer_digest}"
                _ensure_node(layer_id, {"id": layer_id, "label": layer_digest[:20], "type": "image-layer"})
                edges.append({"source": image_id, "target": layer_id, "relationship": "has-layer"})
                layer_parent = layer_id

            path_id = f"path:{image_archive}:{path_in_image}"
            _ensure_node(path_id, {"id": path_id, "label": path_in_image, "type": f.source_type, "container_evidence": True})
            edges.append({"source": layer_parent, "target": path_id, "relationship": "contains"})
            container_id = path_id
        else:
            file_id = f"src:{f.path}"
            _ensure_node(file_id, {"id": file_id, "label": f.path, "type": f.source_type})
            edges.append({"source": "app", "target": file_id, "relationship": "contains"})
            container_id = file_id

        # --- raw evidence (never merged away) ---
        crypto_id = _raw_evidence_key(f)
        _ensure_node(crypto_id, {
            "id": crypto_id, "label": f.primitive, "type": "cryptographic-asset",
            "status": f.quantum_status.value,
        })
        edges.append({"source": container_id, "target": crypto_id, "relationship": "uses", "finding_id": f.finding_id})

        if f.library:
            lib_id = f"lib:{f.library}:{f.version or ''}"
            _ensure_node(lib_id, {"id": lib_id, "label": f.library, "type": "library", "version": f.version})
            edges.append({"source": container_id, "target": lib_id, "relationship": "depends-on"})
            edges.append({"source": lib_id, "target": crypto_id, "relationship": "implements"})

    # --- correlated logical assets (layered ON TOP of raw evidence, not replacing it) ---
    for corr in _correlate(findings):
        corr_id = corr["id"]
        node = {k: v for k, v in corr.items() if k != "supporting_finding_ids"}
        _ensure_node(corr_id, node)
        by_id = {f.finding_id: f for f in findings}
        for fid in corr["supporting_finding_ids"]:
            f = by_id.get(fid)
            if f is None:
                continue
            edges.append({
                "source": _raw_evidence_key(f), "target": corr_id,
                "relationship": "correlates-to", "finding_id": fid,
                "rule": corr["correlation_rule"],
            })

    return {"nodes": nodes, "edges": edges}
