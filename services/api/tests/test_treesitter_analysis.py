from pathlib import Path

from app.scanner import scan_c_like, scan_source_tree, FUNCTION_UNRESOLVED
from app.recommendations import recommend


def _write(tmp_path: Path, rel: str, content: str) -> Path:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    return p


# ---------------------------------------------------------------------------
# Java
# ---------------------------------------------------------------------------

def test_java_direct_cipher_call(tmp_path: Path):
    _write(tmp_path, "X.java", """
import javax.crypto.Cipher;
class X {
    void f() throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, spec);
    }
}
""")
    findings = scan_c_like(tmp_path / "X.java", tmp_path)
    aes = next(f for f in findings if f.primitive == "AES")
    assert aes.function == "encryption"
    assert aes.metadata.get("structured_parse") is True


def test_java_algorithm_stored_in_constant(tmp_path: Path):
    _write(tmp_path, "X.java", """
import javax.crypto.Cipher;
class X {
    static final String ALG = "AES/GCM/NoPadding";
    void f() throws Exception {
        Cipher c = Cipher.getInstance(ALG);
        c.init(Cipher.DECRYPT_MODE, key, spec);
    }
}
""")
    findings = scan_c_like(tmp_path / "X.java", tmp_path)
    aes = next(f for f in findings if f.primitive == "AES")
    assert aes.function == "decryption"
    assert aes.metadata.get("resolved_spec") == "AES/GCM/NoPadding"


def test_java_signature_getinstance_sign_and_verify(tmp_path: Path):
    _write(tmp_path, "X.java", """
import java.security.Signature;
class X {
    void sign() throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(key);
    }
    void verify() throws Exception {
        Signature v = Signature.getInstance("SHA256withRSA");
        v.initVerify(key);
    }
}
""")
    findings = scan_c_like(tmp_path / "X.java", tmp_path)
    rsa_findings = [f for f in findings if f.primitive == "RSA"]
    functions = {f.function for f in rsa_findings}
    assert "signing" in functions
    assert "signature verification" in functions


def test_java_key_agreement(tmp_path: Path):
    _write(tmp_path, "X.java", """
import javax.crypto.KeyAgreement;
class X {
    void f() throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
    }
}
""")
    findings = scan_c_like(tmp_path / "X.java", tmp_path)
    ecdh = next(f for f in findings if f.primitive == "ECDH")
    assert ecdh.function == "key agreement"


def test_java_wrapper_function_traces_to_primitive(tmp_path: Path):
    _write(tmp_path, "X.java", """
class X {
    void doEncrypt() throws Exception {
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES");
    }
    void topLevel() throws Exception {
        doEncrypt();
    }
}
""")
    findings = scan_c_like(tmp_path / "X.java", tmp_path)
    wrapper_hits = [f for f in findings if f.metadata.get("wrapper_of") == "doEncrypt"]
    assert wrapper_hits, "expected a wrapper finding at the topLevel() call site"
    assert wrapper_hits[0].primitive == "AES"


def test_java_comment_and_string_are_not_findings(tmp_path: Path):
    _write(tmp_path, "X.java", """
class X {
    // We may migrate away from RSA in the future.
    String note = "Documentation: AES-256-GCM and SHA-256 are examples only.";
}
""")
    findings = scan_c_like(tmp_path / "X.java", tmp_path)
    assert findings == []


# ---------------------------------------------------------------------------
# C / C++
# ---------------------------------------------------------------------------

def test_cpp_direct_evp_call(tmp_path: Path):
    _write(tmp_path, "x.cpp", """
#include <openssl/evp.h>
void f() {
    const EVP_MD* d = EVP_sha256();
}
""")
    findings = scan_c_like(tmp_path / "x.cpp", tmp_path)
    sha = next(f for f in findings if f.primitive == "SHA-256")
    assert sha.function == "hash"
    assert sha.metadata.get("structured_parse") is True


def test_cpp_evp_aes_gcm_resolves_direction_from_encrypt_init(tmp_path: Path):
    _write(tmp_path, "x.cpp", """
#include <openssl/evp.h>
void encrypt_data(unsigned char *key, unsigned char *iv) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}
""")
    findings = scan_c_like(tmp_path / "x.cpp", tmp_path)
    aes = next(f for f in findings if f.primitive == "AES")
    assert aes.function == "encryption"


def test_cpp_evp_aes_gcm_unresolved_without_init_context(tmp_path: Path):
    _write(tmp_path, "x.cpp", """
#include <openssl/evp.h>
void f() {
    const EVP_CIPHER* c = EVP_aes_256_gcm();
}
""")
    findings = scan_c_like(tmp_path / "x.cpp", tmp_path)
    aes = next(f for f in findings if f.primitive == "AES")
    assert aes.function == FUNCTION_UNRESOLVED


def test_cpp_wrapper_traces_to_evp_call(tmp_path: Path):
    _write(tmp_path, "x.cpp", """
#include <openssl/evp.h>
void encryptData(unsigned char *key, unsigned char *iv) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}
void wrapperFunc(unsigned char *k, unsigned char *iv) {
    encryptData(k, iv);
}
""")
    findings = scan_c_like(tmp_path / "x.cpp", tmp_path)
    wrapper_hits = [f for f in findings if f.metadata.get("wrapper_of") == "encryptData"]
    assert wrapper_hits, "expected a wrapper finding at wrapperFunc()'s call to encryptData()"
    assert wrapper_hits[0].primitive == "AES"
    assert wrapper_hits[0].function == "encryption"


def test_cpp_libsodium_signing(tmp_path: Path):
    _write(tmp_path, "x.cpp", """
#include <sodium.h>
void f(unsigned char *sig, const unsigned char *m, unsigned long long mlen, const unsigned char *sk) {
    crypto_sign_detached(sig, NULL, m, mlen, sk);
}
""")
    findings = scan_c_like(tmp_path / "x.cpp", tmp_path)
    ed = next(f for f in findings if f.primitive == "ED25519")
    assert ed.function == "signing"


def test_cpp_comment_and_string_are_not_findings(tmp_path: Path):
    _write(tmp_path, "x.cpp", """
// RSA encryption happens elsewhere
const char *message = "AES-256-GCM";
void unrelated() {}
""")
    findings = scan_c_like(tmp_path / "x.cpp", tmp_path)
    assert findings == []


def test_cpp_bare_identifier_reference_is_not_a_call(tmp_path: Path):
    # Referencing a macro/constant (not invoking it) must not be treated as a crypto call.
    _write(tmp_path, "x.cpp", """
#include <openssl/evp.h>
void f() {
    int type = EVP_PKEY_RSA;
}
""")
    findings = scan_c_like(tmp_path / "x.cpp", tmp_path)
    assert findings == []


# ---------------------------------------------------------------------------
# Cryptographic function resolution / RSA PQC-recommendation abstain fix
# ---------------------------------------------------------------------------

def test_rsa_key_generation_abstains_from_pqc_recommendation(tmp_path: Path):
    _write(tmp_path, "X.java", """
import java.security.KeyPairGenerator;
class X {
    void f() throws Exception {
        KeyPairGenerator k = KeyPairGenerator.getInstance("RSA");
    }
}
""")
    findings = scan_c_like(tmp_path / "X.java", tmp_path)
    keygen = next(f for f in findings if f.primitive == "RSA")
    assert keygen.function == "key generation"

    recs = recommend(findings)
    rec = next(r for r in recs if r.current_primitive == "RSA")
    assert rec.status == "abstain"
    assert "ABSTAIN" in rec.candidate


def test_rsa_resolved_encryption_role_still_recommends_ml_kem(tmp_path: Path):
    _write(tmp_path, "x.cpp", """
#include <openssl/rsa.h>
void f(RSA *rsa, unsigned char *out, unsigned char *in) {
    RSA_public_encrypt(256, in, out, rsa, 1);
}
""")
    findings = scan_c_like(tmp_path / "x.cpp", tmp_path)
    rsa = next(f for f in findings if f.primitive == "RSA")
    assert rsa.function == "encryption"

    recs = recommend(findings)
    rec = next(r for r in recs if r.current_primitive == "RSA")
    assert rec.status == "resolved"
    assert "ML-KEM" in rec.candidate


def test_rsa_resolved_signing_role_recommends_ml_dsa(tmp_path: Path):
    _write(tmp_path, "x.cpp", """
#include <openssl/rsa.h>
void f(RSA *rsa, unsigned char *sig, unsigned int *siglen, unsigned char *digest) {
    RSA_sign(0, digest, 32, sig, siglen, rsa);
}
""")
    findings = scan_c_like(tmp_path / "x.cpp", tmp_path)
    rsa = next(f for f in findings if f.primitive == "RSA")
    assert rsa.function == "signing"

    recs = recommend(findings)
    rec = next(r for r in recs if r.current_primitive == "RSA")
    assert rec.status == "resolved"
    assert "ML-DSA" in rec.candidate


def test_seeded_corpus_still_clean_under_treesitter(tmp_path: Path):
    root = Path(__file__).resolve().parents[3] / "samples" / "seeded"
    findings, considered, scanned = scan_source_tree(root)
    assert scanned >= 4
    primitives = [f.primitive for f in findings]
    assert "RSA" in primitives
    assert "AES" in primitives
    assert "SHA-256" in primitives
    assert not any(f.path.endswith("fake_mentions.py") for f in findings)
