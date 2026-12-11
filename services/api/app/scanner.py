from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .knowledge import classify
from .models import CryptoFinding, EvidenceSource, QuantumStatus

SUPPORTED_SUFFIXES = {".py", ".java", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
IGNORED_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "target", "__pycache__"}
MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024

# Sentinel used throughout function-resolution: the call site is recognisably
# cryptographic (primitive/API is known) but the specific operation direction
# (encrypt vs decrypt, sign vs verify) could not be statically determined from
# the evidence available in this file. CipherSetu never guesses a direction —
# recommendations.py treats this as a signal to abstain from a specific PQC
# family recommendation rather than pick one.
FUNCTION_UNRESOLVED = "unknown / unresolved"


def _id(path: str, line: int | None, primitive: str, evidence: str) -> str:
    raw = f"{path}|{line}|{primitive}|{evidence}".encode()
    return "cf-" + hashlib.sha256(raw).hexdigest()[:16]


def _make_finding(
    *, path: str, line: int | None, language: str, library: str | None,
    primitive: str, function: str, evidence: str, confidence: float,
    provenance: list[EvidenceSource], mode: str | None = None,
    key_size: int | None = None, metadata: dict | None = None,
) -> CryptoFinding:
    k = classify(primitive)
    return CryptoFinding(
        finding_id=_id(path, line, primitive, evidence),
        path=path,
        line=line,
        language=language,
        library=library,
        primitive=primitive,
        function=function if function != "unknown" else (k.function if k else "unknown"),
        algorithm_family=k.family if k else primitive,
        mode=mode,
        key_size=key_size,
        confidence=confidence,
        evidence=evidence[:500],
        provenance=provenance,
        quantum_status=k.quantum_status if k else QuantumStatus.UNKNOWN,
        notes=[k.note] if k else [],
        metadata=metadata or {},
    )


# ---------------------------------------------------------------------------
# Python: AST-based detection (unchanged from the original implementation).
# ---------------------------------------------------------------------------

class PythonCryptoVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str):
        self.rel_path = rel_path
        self.findings: list[CryptoFinding] = []
        self.imports: dict[str, str] = {}

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.imports[alias.asname or alias.name.split(".")[0]] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            self.imports[alias.asname or alias.name] = f"{module}.{alias.name}".strip(".")
        self.generic_visit(node)

    @staticmethod
    def _name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            left = PythonCryptoVisitor._name(node.value)
            return f"{left}.{node.attr}" if left else node.attr
        return ""

    def _add(self, node: ast.AST, primitive: str, function: str, evidence: str,
             library: str | None, confidence: float = 0.97,
             mode: str | None = None, key_size: int | None = None) -> None:
        self.findings.append(_make_finding(
            path=self.rel_path,
            line=getattr(node, "lineno", None),
            language="python",
            library=library,
            primitive=primitive,
            function=function,
            evidence=evidence,
            confidence=confidence,
            provenance=[EvidenceSource.AST, EvidenceSource.CALL_SITE],
            mode=mode,
            key_size=key_size,
        ))

    def visit_Call(self, node: ast.Call) -> None:
        name = self._name(node.func)
        lower = name.lower()
        text = name

        if "generate_private_key" in lower and ("rsa" in lower or any("rsa" in v.lower() for v in self.imports.values())):
            key_size = None
            for kw in node.keywords:
                if kw.arg == "key_size" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                    key_size = kw.value.value
            self._add(node, "RSA", "key generation", text, "cryptography", key_size=key_size)

        if name.endswith("SHA256") or "sha256" in lower:
            self._add(node, "SHA-256", "hash", text, "cryptography" if "hashes" in lower else None, confidence=0.95)
        if name.endswith("SHA512") or "sha512" in lower:
            self._add(node, "SHA-512", "hash", text, "cryptography" if "hashes" in lower else None, confidence=0.95)

        if name.endswith("AES") or ".AES" in name:
            self._add(node, "AES", "symmetric encryption", text, "cryptography", confidence=0.96)

        if "ec.generate_private_key" in lower or "ecdh" in lower:
            self._add(node, "ECDH", "key agreement", text, "cryptography", confidence=0.94)

        if "sha1" in lower:
            self._add(node, "SHA-1", "hash", text, None, confidence=0.93)
        if "sha384" in lower:
            self._add(node, "SHA-384", "hash", text, None, confidence=0.93)
        if "des3" in lower or "tripledes" in lower:
            self._add(node, "3DES", "symmetric encryption", text, None, confidence=0.92)
        if lower.endswith(".sign") or lower == "sign":
            # Preserve uncertainty unless a specific primitive is visible in the call path.
            if "rsa" in lower:
                self._add(node, "RSA", "signature", text, "cryptography", confidence=0.92)

        self.generic_visit(node)


def scan_python(path: Path, root: Path) -> list[CryptoFinding]:
    rel = path.relative_to(root).as_posix()
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=rel)
    except (SyntaxError, OSError):
        return []
    visitor = PythonCryptoVisitor(rel)
    visitor.visit(tree)
    return visitor.findings


# ---------------------------------------------------------------------------
# Legacy line/regex heuristic for C/C++/Java. Kept as a safety-net fallback
# for files that Tree-sitter cannot parse (e.g. genuinely malformed source,
# unsupported preprocessor-heavy constructs, or if the optional
# tree-sitter-language-pack dependency is unavailable in a given environment).
# This is never the primary path when Tree-sitter is available.
# ---------------------------------------------------------------------------

def _strip_c_like_comments_and_strings(source: str) -> list[tuple[int, str]]:
    result: list[tuple[int, str]] = []
    in_block = False
    for lineno, raw in enumerate(source.splitlines(), 1):
        line = raw
        out = []
        i = 0
        in_string: str | None = None
        while i < len(line):
            if in_block:
                end = line.find("*/", i)
                if end == -1:
                    i = len(line)
                    continue
                in_block = False
                i = end + 2
                continue
            if in_string:
                if line[i] == "\\":
                    i += 2
                    continue
                if line[i] == in_string:
                    in_string = None
                i += 1
                continue
            if line.startswith("//", i):
                break
            if line.startswith("/*", i):
                in_block = True
                i += 2
                continue
            if line[i] in {'"', "'"}:
                in_string = line[i]
                i += 1
                continue
            out.append(line[i])
            i += 1
        cleaned = "".join(out).strip()
        if cleaned:
            result.append((lineno, cleaned))
    return result


def _legacy_scan_c_like(path: Path, root: Path) -> list[CryptoFinding]:
    rel = path.relative_to(root).as_posix()
    suffix = path.suffix.lower()
    language = "java" if suffix == ".java" else "c/c++"
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    findings: list[CryptoFinding] = []

    if language == "java":
        for lineno, raw_line in enumerate(source.splitlines(), 1):
            code = raw_line.split("//", 1)[0]
            m = re.search(r'Cipher\.getInstance\(\s*"([^"]+)"', code)
            if m:
                spec = m.group(1).upper()
                if spec.startswith("AES"):
                    mode = None
                    parts = spec.split("/")
                    if len(parts) > 1:
                        mode = parts[1]
                    findings.append(_make_finding(
                        path=rel, line=lineno, language=language, library="Java JCE",
                        primitive="AES", function="symmetric encryption", evidence=raw_line.strip(),
                        confidence=0.97, provenance=[EvidenceSource.CALL_SITE], mode=mode,
                    ))
            m = re.search(r'KeyPairGenerator\.getInstance\(\s*"([^"]+)"', code)
            if m:
                alg = m.group(1).upper()
                if alg == "RSA":
                    findings.append(_make_finding(
                        path=rel, line=lineno, language=language, library="Java JCE",
                        primitive="RSA", function="key generation", evidence=raw_line.strip(),
                        confidence=0.97, provenance=[EvidenceSource.CALL_SITE],
                    ))
            m = re.search(r'Signature\.getInstance\(\s*"([^"]+)"', code)
            if m:
                alg = m.group(1).upper()
                if "ECDSA" in alg:
                    primitive = "ECDSA"
                elif "RSA" in alg:
                    primitive = "RSA"
                else:
                    primitive = None
                if primitive:
                    findings.append(_make_finding(
                        path=rel, line=lineno, language=language, library="Java JCE",
                        primitive=primitive, function="signature", evidence=raw_line.strip(),
                        confidence=0.97, provenance=[EvidenceSource.CALL_SITE],
                    ))

    for lineno, line in _strip_c_like_comments_and_strings(source):
        l = line.lower()
        candidates: list[tuple[str, str, str | None]] = []
        if "cipher.getinstance" in l and "aes" in l:
            candidates.append(("AES", "symmetric encryption", "Java JCE"))
        if "signature.getinstance" in l and ("rsa" in l or "ecdsa" in l):
            candidates.append(("ECDSA" if "ecdsa" in l else "RSA", "signature", "Java JCE"))
        if "keypairgenerator.getinstance" in l and "rsa" in l:
            candidates.append(("RSA", "key generation", "Java JCE"))
        if any(token in l for token in ["evp_pkey_rsa", "rsa_generate_key", "rsa_generate_key_ex"]):
            candidates.append(("RSA", "public-key / signature", "OpenSSL"))
        if any(token in l for token in ["evp_aes_256_gcm", "aes_set_encrypt_key", "evp_aes_128_gcm"]):
            candidates.append(("AES", "symmetric encryption", "OpenSSL"))
        if any(token in l for token in ["evp_sha256", "sha256_init", "sha256("]):
            candidates.append(("SHA-256", "hash", "OpenSSL"))
        if any(token in l for token in ["evp_sha1", "sha1_init", "sha1("]):
            candidates.append(("SHA-1", "hash", "OpenSSL"))
        if any(token in l for token in ["evp_sha384", "sha384_init", "sha384("]):
            candidates.append(("SHA-384", "hash", "OpenSSL"))
        if "signature.getinstance" in l and "sha1withrsa" in l:
            candidates.append(("RSA", "signature", "Java JCE"))
        for primitive, function, library in candidates:
            findings.append(_make_finding(
                path=rel, line=lineno, language=language, library=library,
                primitive=primitive, function=function, evidence=line,
                confidence=0.91,
                provenance=[EvidenceSource.CALL_SITE],
            ))
    return findings


# ---------------------------------------------------------------------------
# Tree-sitter structural analysis for C/C++/Java.
#
# This replaces line/regex heuristics with real syntax-tree queries: crypto
# API usage is only reported for actual call/invocation nodes, never for
# identifiers appearing inside comments or string literals (those simply do
# not exist as call nodes in the parsed tree, so false positives of that
# shape are structurally impossible rather than merely filtered out).
# ---------------------------------------------------------------------------

try:
    from tree_sitter_language_pack import get_parser as _ts_get_parser
    _TREE_SITTER_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only if the optional dep is missing.
    _TREE_SITTER_AVAILABLE = False


def _get_parser(language: str):
    if not _TREE_SITTER_AVAILABLE:
        return None
    try:
        return _ts_get_parser(language)
    except Exception:
        return None


def _iter_nodes(node, types: set[str]):
    if node.type in types:
        yield node
    for child in node.children:
        yield from _iter_nodes(child, types)


def _text(node) -> str:
    return node.text.decode(errors="replace")


def _strip_quotes(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] in {'"', "'"} and raw[-1] == raw[0]:
        return raw[1:-1]
    return raw


def _nearest_ancestor(node, types: set[str]):
    n = node.parent
    while n is not None:
        if n.type in types:
            return n
        n = n.parent
    return None


@dataclass
class _ResolvedCall:
    node: object
    line: int
    primitive: str
    function: str
    library: str | None
    confidence: float
    evidence: str
    mode: str | None = None
    key_size: int | None = None
    metadata: dict | None = None


# ---- Java -------------------------------------------------------------

# class name -> whether direction/role can be resolved purely from the spec string,
# and how to look up a subsequent call that pins down direction.
_JAVA_DIGEST_SPECS = {
    "SHA-1": "SHA-1", "SHA1": "SHA-1", "SHA-256": "SHA-256", "SHA256": "SHA-256",
    "SHA-384": "SHA-384", "SHA384": "SHA-384", "SHA-512": "SHA-512", "SHA512": "SHA-512",
    "MD5": "MD5",
}
_JAVA_KEYAGREEMENT_SPECS = {"ECDH": "ECDH", "DH": "DH", "X25519": "X25519", "X448": "X448"}
_JAVA_KEYPAIR_SPECS = {"RSA": "RSA", "DSA": "DSA", "EC": "ECDSA", "ED25519": "ED25519", "ED448": "ED448",
                        "X25519": "X25519", "X448": "X448"}

_JAVA_BC_OBJECT_RULES: dict[str, tuple[str, str]] = {
    "SHA256Digest": ("SHA-256", "hash"), "SHA1Digest": ("SHA-1", "hash"),
    "SHA384Digest": ("SHA-384", "hash"), "SHA512Digest": ("SHA-512", "hash"),
    "MD5Digest": ("MD5", "hash"),
    "RSAEngine": ("RSA", FUNCTION_UNRESOLVED),
    "ECDSASigner": ("ECDSA", FUNCTION_UNRESOLVED),
    "Ed25519Signer": ("ED25519", FUNCTION_UNRESOLVED),
    "HMac": ("HMAC", "message authentication"),
}


def _java_string_constants(root) -> dict[str, str]:
    constants: dict[str, str] = {}
    for decl_type in ("field_declaration", "local_variable_declaration"):
        for decl in _iter_nodes(root, {decl_type}):
            for vd in _iter_nodes(decl, {"variable_declarator"}):
                name_node = vd.child_by_field_name("name")
                value_node = vd.child_by_field_name("value")
                if name_node is None or value_node is None:
                    continue
                if value_node.type == "string_literal":
                    constants[_text(name_node)] = _strip_quotes(_text(value_node))
    return constants


def _java_resolve_arg_string(arg_node, constants: dict[str, str]) -> str | None:
    if arg_node is None:
        return None
    if arg_node.type == "string_literal":
        return _strip_quotes(_text(arg_node))
    if arg_node.type == "identifier":
        return constants.get(_text(arg_node))
    return None


def _java_first_arg(args_node):
    for child in args_node.children:
        if child.type not in {"(", ")", ","}:
            return child
    return None


def _java_enclosing_var_name(node) -> str | None:
    """Walk upward to find the variable name that receives this expression's result,
    e.g. `Cipher c = Cipher.getInstance(...)` -> "c"."""
    vd = _nearest_ancestor(node, {"variable_declarator"})
    if vd is not None:
        name_node = vd.child_by_field_name("name")
        if name_node is not None:
            return _text(name_node)
    assign = _nearest_ancestor(node, {"assignment_expression"})
    if assign is not None:
        left = assign.child_by_field_name("left")
        if left is not None and left.type == "identifier":
            return _text(left)
    return None


def _java_find_calls_on_var(root, var_name: str, names: set[str]):
    for mi in _iter_nodes(root, {"method_invocation"}):
        obj = mi.child_by_field_name("object")
        name = mi.child_by_field_name("name")
        if obj is None or name is None:
            continue
        obj_text = _text(obj)
        if obj_text != var_name and not obj_text.endswith("." + var_name):
            continue
        if _text(name) in names:
            yield mi


def _java_resolve_cipher_direction(root, var_name: str) -> str:
    for mi in _java_find_calls_on_var(root, var_name, {"init"}):
        args = mi.child_by_field_name("arguments")
        args_text = _text(args) if args else ""
        if "ENCRYPT_MODE" in args_text or "WRAP_MODE" in args_text:
            return "encryption"
        if "DECRYPT_MODE" in args_text or "UNWRAP_MODE" in args_text:
            return "decryption"
    return FUNCTION_UNRESOLVED


def _java_resolve_signature_direction(root, var_name: str) -> str:
    for mi in _java_find_calls_on_var(root, var_name, {"initSign"}):
        return "signing"
    for mi in _java_find_calls_on_var(root, var_name, {"initVerify"}):
        return "signature verification"
    return FUNCTION_UNRESOLVED


def _java_classify_getinstance(cls: str, spec: str) -> tuple[str, str, bool] | None:
    """Returns (primitive, function, direction_needs_resolution)."""
    spec_upper = spec.upper()
    if cls == "Cipher":
        first = spec_upper.split("/")[0]
        primitive = {
            "AES": "AES", "DES": "DES", "DESEDE": "3DES", "RSA": "RSA", "CHACHA20": "CHACHA20",
        }.get(first)
        if primitive is None:
            return None
        return primitive, FUNCTION_UNRESOLVED, True
    if cls == "KeyPairGenerator":
        primitive = _JAVA_KEYPAIR_SPECS.get(spec_upper)
        if primitive is None:
            return None
        return primitive, "key generation", False
    if cls == "Signature":
        if "ECDSA" in spec_upper:
            primitive = "ECDSA"
        elif "RSA" in spec_upper:
            primitive = "RSA"
        elif "ED25519" in spec_upper:
            primitive = "ED25519"
        elif "ED448" in spec_upper:
            primitive = "ED448"
        elif "DSA" in spec_upper:
            primitive = "DSA"
        else:
            return None
        return primitive, FUNCTION_UNRESOLVED, True
    if cls == "KeyAgreement":
        primitive = _JAVA_KEYAGREEMENT_SPECS.get(spec_upper)
        if primitive is None:
            return None
        return primitive, "key agreement", False
    if cls == "MessageDigest":
        primitive = _JAVA_DIGEST_SPECS.get(spec_upper)
        if primitive is None:
            return None
        return primitive, "hash", False
    if cls == "Mac":
        if "HMAC" in spec_upper:
            return "HMAC", "message authentication", False
        return None
    return None


def scan_java_treesitter(path: Path, root: Path) -> list[CryptoFinding] | None:
    parser = _get_parser("java")
    if parser is None:
        return None
    rel = path.relative_to(root).as_posix()
    try:
        source = path.read_bytes()
        tree = parser.parse(source)
    except Exception:
        return None
    if tree.root_node.has_error and tree.root_node.child_count == 0:
        return None

    root_node = tree.root_node
    constants = _java_string_constants(root_node)

    # Map method name -> method_declaration node, for wrapper tracing.
    method_map: dict[str, object] = {}
    for md in _iter_nodes(root_node, {"method_declaration", "constructor_declaration"}):
        name_node = md.child_by_field_name("name")
        if name_node is not None:
            method_map[_text(name_node)] = md

    findings: list[CryptoFinding] = []
    # method_declaration node -> list of resolved primitive/function pairs found directly inside it.
    method_direct_hits: dict[object, list[tuple[str, str]]] = {}

    def _record(node, primitive: str, function: str) -> None:
        enclosing = _nearest_ancestor(node, {"method_declaration", "constructor_declaration"})
        if enclosing is not None:
            method_direct_hits.setdefault(enclosing, []).append((primitive, function))

    for mi in _iter_nodes(root_node, {"method_invocation"}):
        obj = mi.child_by_field_name("object")
        name = mi.child_by_field_name("name")
        if obj is None or name is None or _text(name) != "getInstance":
            continue
        cls = _text(obj).split(".")[-1]
        args = mi.child_by_field_name("arguments")
        first_arg = _java_first_arg(args) if args is not None else None
        spec = _java_resolve_arg_string(first_arg, constants)
        if spec is None:
            # Algorithm string not statically resolvable (dynamic/unknown source) — abstain
            # rather than fabricate a primitive.
            continue
        classified = _java_classify_getinstance(cls, spec)
        if classified is None:
            continue
        primitive, function, needs_direction = classified
        if needs_direction:
            var_name = _java_enclosing_var_name(mi)
            if var_name:
                if cls == "Cipher":
                    function = _java_resolve_cipher_direction(root_node, var_name)
                elif cls == "Signature":
                    function = _java_resolve_signature_direction(root_node, var_name)
        line = mi.start_point[0] + 1
        confidence = 0.97 if function != FUNCTION_UNRESOLVED else 0.93
        findings.append(_make_finding(
            path=rel, line=line, language="java", library="Java JCE",
            primitive=primitive, function=function,
            evidence=f"{cls}.getInstance(\"{spec}\")",
            confidence=confidence, provenance=[EvidenceSource.AST, EvidenceSource.CALL_SITE],
            metadata={"structured_parse": True, "resolved_spec": spec},
        ))
        _record(mi, primitive, function)

    # BouncyCastle-style `new XxxDigest()/new XxxSigner()` object construction.
    for oce in _iter_nodes(root_node, {"object_creation_expression"}):
        type_node = oce.child_by_field_name("type")
        if type_node is None:
            continue
        cls = _text(type_node).split("<")[0].strip()
        rule = _JAVA_BC_OBJECT_RULES.get(cls)
        if rule is None:
            continue
        primitive, function = rule
        line = oce.start_point[0] + 1
        confidence = 0.9 if function != FUNCTION_UNRESOLVED else 0.85
        findings.append(_make_finding(
            path=rel, line=line, language="java", library="BouncyCastle",
            primitive=primitive, function=function,
            evidence=f"new {cls}(...)",
            confidence=confidence, provenance=[EvidenceSource.AST, EvidenceSource.CALL_SITE],
            metadata={"structured_parse": True},
        ))
        _record(oce, primitive, function)

    # Wrapper tracing (bounded, depth 1): a bare call `helper(...)` to a locally
    # defined method whose body directly contains a recognised crypto call.
    for mi in _iter_nodes(root_node, {"method_invocation"}):
        obj = mi.child_by_field_name("object")
        name = mi.child_by_field_name("name")
        if obj is not None or name is None:
            continue
        callee_name = _text(name)
        callee_node = method_map.get(callee_name)
        if callee_node is None:
            continue
        caller = _nearest_ancestor(mi, {"method_declaration", "constructor_declaration"})
        if caller is callee_node:
            continue
        hits = method_direct_hits.get(callee_node) or []
        seen_pairs: set[tuple[str, str]] = set()
        for primitive, function in hits:
            if (primitive, function) in seen_pairs:
                continue
            seen_pairs.add((primitive, function))
            line = mi.start_point[0] + 1
            findings.append(_make_finding(
                path=rel, line=line, language="java", library=None,
                primitive=primitive, function=function,
                evidence=f"Call to `{callee_name}(...)`, which internally performs a {primitive} "
                         f"{function if function != FUNCTION_UNRESOLVED else 'cryptographic'} operation",
                confidence=0.85, provenance=[EvidenceSource.AST, EvidenceSource.CALL_SITE],
                metadata={"structured_parse": True, "wrapper_of": callee_name,
                          "resolved_via": "intra-file bounded call-graph (depth 1)"},
            ))

    return findings


# ---- C/C++ --------------------------------------------------------------

# exact function-name -> (primitive, function, ambiguous_direction)
_CPP_DIRECT_RULES: dict[str, tuple[str, str, bool]] = {
    "EVP_aes_128_gcm": ("AES", FUNCTION_UNRESOLVED, True), "EVP_aes_192_gcm": ("AES", FUNCTION_UNRESOLVED, True),
    "EVP_aes_256_gcm": ("AES", FUNCTION_UNRESOLVED, True), "EVP_aes_128_cbc": ("AES", FUNCTION_UNRESOLVED, True),
    "EVP_aes_192_cbc": ("AES", FUNCTION_UNRESOLVED, True), "EVP_aes_256_cbc": ("AES", FUNCTION_UNRESOLVED, True),
    "EVP_aes_128_ctr": ("AES", FUNCTION_UNRESOLVED, True), "EVP_aes_256_ctr": ("AES", FUNCTION_UNRESOLVED, True),
    "EVP_aes_128_ecb": ("AES", FUNCTION_UNRESOLVED, True), "EVP_aes_256_ecb": ("AES", FUNCTION_UNRESOLVED, True),
    "EVP_des_ede3_cbc": ("3DES", FUNCTION_UNRESOLVED, True), "EVP_des_ede3": ("3DES", FUNCTION_UNRESOLVED, True),
    "EVP_chacha20": ("CHACHA20", FUNCTION_UNRESOLVED, True),
    "EVP_sha1": ("SHA-1", "hash", False), "EVP_sha256": ("SHA-256", "hash", False),
    "EVP_sha384": ("SHA-384", "hash", False), "EVP_sha512": ("SHA-512", "hash", False),
    "EVP_md5": ("MD5", "hash", False),
    "RSA_generate_key": ("RSA", "key generation", False), "RSA_generate_key_ex": ("RSA", "key generation", False),
    "RSA_public_encrypt": ("RSA", "encryption", False), "RSA_private_decrypt": ("RSA", "decryption", False),
    "RSA_sign": ("RSA", "signing", False), "RSA_verify": ("RSA", "signature verification", False),
    "ECDSA_sign": ("ECDSA", "signing", False), "ECDSA_verify": ("ECDSA", "signature verification", False),
    "EC_KEY_generate_key": ("ECDSA", "key generation", False), "EC_KEY_new": ("ECDSA", "key generation", False),
    "ECDH_compute_key": ("ECDH", "key agreement", False), "EVP_PKEY_derive": ("ECDH", "key agreement", False),
    "HMAC": ("HMAC", "message authentication", False), "HMAC_Init_ex": ("HMAC", "message authentication", False),
    "crypto_sign_detached": ("ED25519", "signing", False), "crypto_sign": ("ED25519", "signing", False),
    "crypto_sign_verify_detached": ("ED25519", "signature verification", False),
    "crypto_sign_keypair": ("ED25519", "key generation", False),
    "crypto_box_easy": ("XSALSA20", "encryption", False), "crypto_secretbox_easy": ("XSALSA20", "encryption", False),
    "crypto_box_open_easy": ("XSALSA20", "decryption", False),
    "crypto_secretbox_open_easy": ("XSALSA20", "decryption", False),
    "crypto_scalarmult": ("X25519", "key agreement", False),
    "crypto_generichash": ("BLAKE2B", "hash", False),
}
_CPP_ENCRYPT_INIT_RE = re.compile(r"^EVP_(Encrypt|Decrypt|Cipher)Init")


def _cpp_string_constants(root) -> dict[str, str]:
    constants: dict[str, str] = {}
    for pd in _iter_nodes(root, {"preproc_def"}):
        name_node = pd.child_by_field_name("name")
        value_node = pd.child_by_field_name("value")
        if name_node is None or value_node is None:
            continue
        constants[_text(name_node)] = _strip_quotes(_text(value_node))
    for idecl in _iter_nodes(root, {"init_declarator"}):
        declr = idecl.child_by_field_name("declarator")
        value = idecl.child_by_field_name("value")
        if declr is None or value is None or value.type != "string_literal":
            continue
        ident = next(iter(_iter_nodes(declr, {"identifier"})), None)
        if ident is not None:
            constants[_text(ident)] = _strip_quotes(_text(value))
    return constants


def _cpp_resolve_direction(call_node) -> str:
    arglist = call_node.parent
    if arglist is None or arglist.type != "argument_list":
        return FUNCTION_UNRESOLVED
    enclosing_call = arglist.parent
    if enclosing_call is None or enclosing_call.type != "call_expression":
        return FUNCTION_UNRESOLVED
    fn_node = enclosing_call.child_by_field_name("function")
    if fn_node is None:
        return FUNCTION_UNRESOLVED
    fn_name = _text(fn_node)
    m = _CPP_ENCRYPT_INIT_RE.match(fn_name)
    if not m:
        return FUNCTION_UNRESOLVED
    kind = m.group(1)
    if kind == "Encrypt":
        return "encryption"
    if kind == "Decrypt":
        return "decryption"
    # EVP_CipherInit*: direction is a runtime "enc" flag; only resolvable if a literal 0/1 is passed.
    enclosing_args = enclosing_call.child_by_field_name("arguments")
    if enclosing_args is not None:
        literal_children = [c for c in enclosing_args.children if c.type == "number_literal"]
        if literal_children:
            val = _text(literal_children[-1])
            if val == "1":
                return "encryption"
            if val == "0":
                return "decryption"
    return FUNCTION_UNRESOLVED


def _cpp_function_definition_name(fd_node) -> str | None:
    declr = fd_node.child_by_field_name("declarator")
    if declr is None:
        return None
    inner = declr.child_by_field_name("declarator") if declr.type == "function_declarator" else declr
    if inner is None:
        inner = declr
    for ident in _iter_nodes(inner, {"identifier", "field_identifier"}):
        return _text(ident)
    return None


def scan_cpp_treesitter(path: Path, root: Path) -> list[CryptoFinding] | None:
    parser = _get_parser("cpp")
    if parser is None:
        return None
    rel = path.relative_to(root).as_posix()
    try:
        source = path.read_bytes()
        tree = parser.parse(source)
    except Exception:
        return None
    if tree.root_node.has_error and tree.root_node.child_count == 0:
        return None

    root_node = tree.root_node
    constants = _cpp_string_constants(root_node)  # reserved for future constant-driven APIs

    function_map: dict[str, object] = {}
    for fd in _iter_nodes(root_node, {"function_definition"}):
        fname = _cpp_function_definition_name(fd)
        if fname:
            function_map[fname] = fd

    findings: list[CryptoFinding] = []
    function_direct_hits: dict[object, list[tuple[str, str]]] = {}

    def _record(node, primitive: str, function: str) -> None:
        enclosing = _nearest_ancestor(node, {"function_definition"})
        if enclosing is not None:
            function_direct_hits.setdefault(enclosing, []).append((primitive, function))

    library_by_primitive = {
        "AES": "OpenSSL", "3DES": "OpenSSL", "CHACHA20": "OpenSSL", "SHA-1": "OpenSSL",
        "SHA-256": "OpenSSL", "SHA-384": "OpenSSL", "SHA-512": "OpenSSL", "MD5": "OpenSSL",
        "RSA": "OpenSSL", "ECDSA": "OpenSSL", "ECDH": "OpenSSL", "HMAC": "OpenSSL",
        "ED25519": "libsodium", "XSALSA20": "libsodium", "X25519": "libsodium", "BLAKE2B": "libsodium",
    }

    for ce in _iter_nodes(root_node, {"call_expression"}):
        fn_node = ce.child_by_field_name("function")
        if fn_node is None or fn_node.type != "identifier":
            continue
        fn_name = _text(fn_node)
        rule = _CPP_DIRECT_RULES.get(fn_name)
        if rule is None:
            continue
        primitive, function, ambiguous = rule
        if ambiguous:
            function = _cpp_resolve_direction(ce)
        line = ce.start_point[0] + 1
        confidence = 0.95 if function != FUNCTION_UNRESOLVED else 0.9
        findings.append(_make_finding(
            path=rel, line=line, language="c/c++", library=library_by_primitive.get(primitive),
            primitive=primitive, function=function,
            evidence=f"{fn_name}(...)",
            confidence=confidence, provenance=[EvidenceSource.AST, EvidenceSource.CALL_SITE],
            metadata={"structured_parse": True},
        ))
        _record(ce, primitive, function)

    # Wrapper tracing (bounded, depth 1): a call to a locally-defined function whose
    # body directly contains a recognised crypto call.
    for ce in _iter_nodes(root_node, {"call_expression"}):
        fn_node = ce.child_by_field_name("function")
        if fn_node is None or fn_node.type != "identifier":
            continue
        callee_name = _text(fn_node)
        if callee_name in _CPP_DIRECT_RULES:
            continue
        callee_node = function_map.get(callee_name)
        if callee_node is None:
            continue
        caller = _nearest_ancestor(ce, {"function_definition"})
        if caller is callee_node:
            continue
        hits = function_direct_hits.get(callee_node) or []
        seen_pairs: set[tuple[str, str]] = set()
        for primitive, function in hits:
            if (primitive, function) in seen_pairs:
                continue
            seen_pairs.add((primitive, function))
            line = ce.start_point[0] + 1
            findings.append(_make_finding(
                path=rel, line=line, language="c/c++", library=library_by_primitive.get(primitive),
                primitive=primitive, function=function,
                evidence=f"Call to `{callee_name}(...)`, which internally performs a {primitive} "
                         f"{function if function != FUNCTION_UNRESOLVED else 'cryptographic'} operation",
                confidence=0.85, provenance=[EvidenceSource.AST, EvidenceSource.CALL_SITE],
                metadata={"structured_parse": True, "wrapper_of": callee_name,
                          "resolved_via": "intra-file bounded call-graph (depth 1)"},
            ))

    return findings


def scan_c_like(path: Path, root: Path) -> list[CryptoFinding]:
    suffix = path.suffix.lower()
    if suffix == ".java":
        result = scan_java_treesitter(path, root)
    else:
        result = scan_cpp_treesitter(path, root)
    if result is not None:
        return result
    # Tree-sitter unavailable or failed to parse this file at all: fall back to the
    # legacy heuristic rather than silently dropping evidence.
    return _legacy_scan_c_like(path, root)


# ---------------------------------------------------------------------------
# Tree walking / orchestration (unchanged).
# ---------------------------------------------------------------------------

def iter_source_files(root: Path) -> Iterable[Path]:
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in SUPPORTED_SUFFIXES:
            continue
        try:
            if path.stat().st_size > MAX_SOURCE_FILE_BYTES:
                continue
        except OSError:
            continue
        yield path


def scan_source_tree(root: Path) -> tuple[list[CryptoFinding], int, int]:
    findings: list[CryptoFinding] = []
    considered = 0
    scanned = 0
    for path in iter_source_files(root):
        considered += 1
        if path.suffix.lower() == ".py":
            findings.extend(scan_python(path, root))
            scanned += 1
        else:
            findings.extend(scan_c_like(path, root))
            scanned += 1
    # deterministic order for repeatable tests/reports
    findings.sort(key=lambda f: (f.path, f.line or 0, f.primitive, f.finding_id))
    return findings, considered, scanned
